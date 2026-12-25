const express = require("express");
const cors = require("cors");
const net = require("node:net");
const dns = require("node:dns").promises;

const app = express();
const PORT = process.env.PORT || 3000;

// ==========================================
// CONFIGURATION
// ==========================================

const FRONTEND_ORIGIN = "https://arumnasha388-oss.github.io";

const VIRUSTOTAL_API_KEY = process.env.VIRUSTOTAL_API_KEY;
const CLOUDFLARE_ACCOUNT_ID = process.env.CLOUDFLARE_ACCOUNT_ID;
const CLOUDFLARE_API_TOKEN = process.env.CLOUDFLARE_API_TOKEN;

const AI_MODEL = "@cf/meta/llama-3.1-8b-instruct-fast";

// ==========================================
// SERVER SETTINGS
// ==========================================

app.set("trust proxy", 1);

app.use(cors({
    origin: FRONTEND_ORIGIN,
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["Content-Type"]
}));

app.use(express.json({ limit: "10kb" }));

// ==========================================
// RATE LIMITER
// ==========================================

function createRateLimiter(maxRequests) {
    const requests = new Map();

    return (req, res, next) => {
        const now = Date.now();
        const key = req.ip || "unknown";
        const windowMs = 60000;

        const recent = (requests.get(key) || [])
            .filter(time => now - time < windowMs);

        if (recent.length >= maxRequests) {
            return res.status(429).json({
                success: false,
                error: "Terlalu banyak permintaan. Coba lagi nanti."
            });
        }

        recent.push(now);
        requests.set(key, recent);

        next();
    };
}

const scanRateLimit = createRateLimiter(4);
const analysisRateLimit = createRateLimiter(15);
const aiRateLimit = createRateLimiter(8);
const ipRateLimit = createRateLimiter(15);
const emailRateLimit = createRateLimiter(10);

// ==========================================
// GENERAL HELPERS
// ==========================================

function errorResponse(res, status, message) {
    return res.status(status).json({
        success: false,
        error: message
    });
}

function isValidString(value, maxLength) {
    return (
        typeof value === "string" &&
        value.trim().length > 0 &&
        value.length <= maxLength
    );
}

// ==========================================
// VIRUSTOTAL HELPER
// ==========================================

async function virusTotalRequest(url, options = {}) {
    if (!VIRUSTOTAL_API_KEY) {
        const error = new Error(
            "VirusTotal API key belum dikonfigurasi."
        );

        error.status = 503;
        throw error;
    }

    const response = await fetch(url, {
        ...options,
        headers: {
            "x-apikey": VIRUSTOTAL_API_KEY,
            ...(options.headers || {})
        },
        signal: AbortSignal.timeout(20000)
    });

    let data;

    try {
        data = await response.json();
    } catch {
        data = {};
    }

    if (!response.ok) {
        const error = new Error(
            data?.error?.message ||
            "VirusTotal request failed."
        );

        error.status = response.status;
        throw error;
    }

    return data;
}

// ==========================================
// EMAIL VALIDATION
// ==========================================

function validateEmail(email) {
    if (
        typeof email !== "string" ||
        email.length < 5 ||
        email.length > 254
    ) {
        return false;
    }

    const parts = email.trim().split("@");

    if (parts.length !== 2) return false;

    const [local, domain] = parts;

    if (
        !local ||
        local.length > 64 ||
        !domain ||
        domain.length > 253
    ) {
        return false;
    }

    if (
        !/^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local) ||
        local.startsWith(".") ||
        local.endsWith(".") ||
        local.includes("..")
    ) {
        return false;
    }

    const labels = domain.split(".");

    if (labels.length < 2) return false;

    return labels.every(label =>
        label.length >= 1 &&
        label.length <= 63 &&
        /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label)
    );
}

// ==========================================
// DISPOSABLE EMAIL DATABASE
// ==========================================

const disposableDomains = new Set([
    "mailinator.com",
    "tempmail.com",
    "10minutemail.com",
    "guerrillamail.com",
    "throwawaymail.com",
    "yopmail.com",
    "temp-mail.org",
    "getnada.com",
    "dispostable.com",
    "maildrop.cc"
]);

// ==========================================
// DNS HELPERS
// ==========================================

async function lookupMX(domain) {
    try {
        const records = await dns.resolveMx(domain);

        return {
            available: records.length > 0,
            records: records
                .sort((a, b) => a.priority - b.priority)
                .map(record => ({
                    priority: record.priority,
                    exchange: record.exchange
                }))
        };
    } catch {
        return {
            available: false,
            records: []
        };
    }
}

async function lookupTXT(domain) {
    try {
        return await dns.resolveTxt(domain);
    } catch {
        return [];
    }
}

async function lookupDomainAddress(domain) {
    try {
        const records = await dns.lookup(domain, {
            all: true
        });

        return records.map(record => ({
            address: record.address,
            family: record.family
        }));
    } catch {
        return [];
    }
}

// ==========================================
// EMAIL DOMAIN INTELLIGENCE
// ==========================================

async function analyzeEmailDomain(domain) {
    const [mx, txt, dmarcTXT, addresses] =
        await Promise.all([
            lookupMX(domain),
            lookupTXT(domain),
            lookupTXT(`_dmarc.${domain}`),
            lookupDomainAddress(domain)
        ]);

    const txtRecords = txt.map(record =>
        record.join("")
    );

    const dmarcRecords = dmarcTXT.map(record =>
        record.join("")
    );

    const spf = txtRecords.find(record =>
        record.toLowerCase().startsWith("v=spf1")
    ) || null;

    const dmarc = dmarcRecords.find(record =>
        record.toLowerCase().startsWith("v=dmarc1")
    ) || null;

    return {
        mx,
        addresses,
        spf: {
            found: Boolean(spf),
            record: spf
        },
        dmarc: {
            found: Boolean(dmarc),
            record: dmarc
        }
    };
}

// ==========================================
// EMAIL HEADER ANALYZER
// ==========================================

function analyzeEmailHeaders(input) {
    if (
        typeof input !== "string" ||
        !input.trim() ||
        input.length > 8000
    ) {
        return null;
    }

    const lines = input.split(/\r?\n/);
    const unfolded = [];

    for (const line of lines) {
        if (/^\s/.test(line) && unfolded.length) {
            unfolded[unfolded.length - 1] +=
                " " + line.trim();
        } else {
            unfolded.push(line);
        }
    }

    const getHeader = name => {
        const line = unfolded.find(item =>
            new RegExp("^" + name + "\\s*:", "i").test(item)
        );

        if (!line) return null;

        return line
            .replace(new RegExp("^" + name + "\\s*:", "i"), "")
            .trim();
    };

    const received = unfolded
        .filter(line => /^Received\s*:/i.test(line))
        .map(line =>
            line.replace(/^Received\s*:\s*/i, "").trim()
        );

    const authentication =
        getHeader("Authentication-Results");

    const indicators = [];

    if (!getHeader("From")) {
        indicators.push("Header From tidak ditemukan.");
    }

    if (!getHeader("Date")) {
        indicators.push("Header Date tidak ditemukan.");
    }

    if (!received.length) {
        indicators.push("Received header tidak ditemukan.");
    }

    return {
        subject: getHeader("Subject"),
        from: getHeader("From"),
        to: getHeader("To"),
        date: getHeader("Date"),
        message_id: getHeader("Message-ID"),
        authentication_results: authentication,
        received_count: received.length,
        received_servers: received,
        indicators,
        note: "Header email dapat dimanipulasi. Data ini bukan bukti identitas atau lokasi pengirim."
    };
}

// ==========================================
// HEALTH CHECK
// ==========================================

app.get("/health", (req, res) => {
    res.json({
        success: true,
        system: "JUSTL SECURITY",
        version: "3.3",
        backend: "online",

        integrations: {
            virustotal: VIRUSTOTAL_API_KEY
                ? "configured"
                : "not_connected",

            cloudflare_ai:
                CLOUDFLARE_ACCOUNT_ID &&
                CLOUDFLARE_API_TOKEN
                    ? "configured"
                    : "not_connected",

            ip_analyzer: "available",
            email_analyzer: "available",
            email_header_analyzer: "available"
        },

        ai_model: AI_MODEL,
        timestamp: new Date().toISOString()
    });
});

// ==========================================
// IP ANALYZER
// ==========================================

app.post(
    "/api/ip/analyze",
    ipRateLimit,
    async (req, res) => {
        try {
            const inputIP = req.body?.ip;

            if (!isValidString(inputIP, 100)) {
                return errorResponse(
                    res,
                    400,
                    "Masukkan alamat IP yang valid."
                );
            }

            const ip = inputIP.trim();
            const ipVersion = net.isIP(ip);

            if (!ipVersion) {
                return errorResponse(
                    res,
                    400,
                    "Format alamat IPv4 atau IPv6 tidak valid."
                );
            }

            const response = await fetch(
                `https://ipwho.is/${encodeURIComponent(ip)}`,
                {
                    headers: {
                        Accept: "application/json"
                    },
                    signal: AbortSignal.timeout(15000)
                }
            );

            if (!response.ok) {
                return errorResponse(
                    res,
                    502,
                    "Layanan IP intelligence tidak tersedia."
                );
            }

            const data = await response.json();

            if (!data.success) {
                return errorResponse(
                    res,
                    400,
                    data.message || "IP tidak dapat dianalisis."
                );
            }

            const connection = data.connection || {};
            const security = data.security || {};

            const indicators = [];

            if (security.is_vpn) {
                indicators.push("VPN detected");
            }

            if (security.is_proxy) {
                indicators.push("Proxy detected");
            }

            if (security.is_tor) {
                indicators.push("Tor detected");
            }

            if (security.is_hosting) {
                indicators.push("Hosting provider");
            }

            let riskLevel = "INFORMATIONAL";

            if (
                security.is_tor ||
                security.is_proxy
            ) {
                riskLevel = "REVIEW REQUIRED";
            } else if (
                security.is_vpn ||
                security.is_hosting
            ) {
                riskLevel = "LOW";
            }

            return res.json({
                success: true,
                analyzer: "JUSTL IP INTELLIGENCE",

                result: {
                    ip: data.ip,
                    version: ipVersion === 4
                        ? "IPv4"
                        : "IPv6",

                    location: {
                        country: data.country || "Unknown",
                        country_code: data.country_code || "Unknown",
                        region: data.region || "Unknown",
                        city: data.city || "Unknown",
                        continent: data.continent || "Unknown"
                    },

                    network: {
                        isp: connection.isp || "Unknown",
                        organization: connection.org || "Unknown",
                        asn: connection.asn || "Unknown"
                    },

                    security: {
                        vpn: security.is_vpn ?? null,
                        proxy: security.is_proxy ?? null,
                        tor: security.is_tor ?? null,
                        hosting: security.is_hosting ?? null,
                        indicators
                    },

                    assessment: {
                        risk_level: riskLevel,
                        note: "Indikator jaringan bukan bukti bahwa IP melakukan aktivitas berbahaya."
                    }
                },

                source: "ipwho.is",
                timestamp: new Date().toISOString()
            });

        } catch (error) {
            console.error(
                "IP Analyzer Error:",
                error.message
            );

            return errorResponse(
                res,
                error.name === "TimeoutError" ? 504 : 502,
                "Gagal melakukan analisis IP."
            );
        }
    }
);

// ==========================================
// EMAIL ANALYZER
// ==========================================

app.post(
    "/api/email/analyze",
    emailRateLimit,
    async (req, res) => {
        try {
            const input = req.body?.email;

            if (!isValidString(input, 254)) {
                return errorResponse(
                    res,
                    400,
                    "Masukkan alamat email yang valid."
                );
            }

            const email = input.trim().toLowerCase();

            if (!validateEmail(email)) {
                return errorResponse(
                    res,
                    400,
                    "Format alamat email tidak valid."
                );
            }

            const domain = email.split("@")[1];

            const domainInfo =
                await analyzeEmailDomain(domain);

            const indicators = [];

            if (!domainInfo.mx.available) {
                indicators.push(
                    "MX record tidak ditemukan atau tidak dapat diperiksa."
                );
            }

            if (!domainInfo.spf.found) {
                indicators.push(
                    "SPF record tidak ditemukan."
                );
            }

            if (!domainInfo.dmarc.found) {
                indicators.push(
                    "DMARC record tidak ditemukan."
                );
            }

            if (!domainInfo.addresses.length) {
                indicators.push(
                    "DNS address record tidak ditemukan."
                );
            }

            const disposable =
                disposableDomains.has(domain);

            if (disposable) {
                indicators.push(
                    "Domain termasuk daftar email sementara yang dikenal."
                );
            }

            let riskLevel = "LOW";

            if (
                disposable ||
                (
                    !domainInfo.mx.available &&
                    !domainInfo.addresses.length
                )
            ) {
                riskLevel = "HIGH";
            } else if (
                !domainInfo.spf.found ||
                !domainInfo.dmarc.found ||
                !domainInfo.mx.available
            ) {
                riskLevel = "MEDIUM";
            }

            return res.json({
                success: true,
                analyzer: "JUSTL EMAIL INTELLIGENCE",

                result: {
                    email,
                    domain,

                    validation: {
                        format_valid: true,
                        domain_valid:
                            domainInfo.addresses.length > 0
                    },

                    domain_intelligence: {
                        mx: domainInfo.mx,
                        addresses: domainInfo.addresses,
                        spf: domainInfo.spf,
                        dmarc: domainInfo.dmarc
                    },

                    reputation: {
                        disposable_email: disposable,
                        reputation_check:
                            "Not independently verified"
                    },

                    assessment: {
                        risk_level: riskLevel,
                        indicators,
                        note: "Analisis ini memeriksa indikator teknis domain. Tidak membuktikan kepemilikan atau keberadaan mailbox."
                    }
                },

                source: "DNS lookup",
                timestamp: new Date().toISOString()
            });

        } catch (error) {
            console.error(
                "Email Analyzer Error:",
                error.message
            );

            return errorResponse(
                res,
                502,
                "Gagal melakukan analisis email."
            );
        }
    }
);

// ==========================================
// EMAIL HEADER ANALYZER
// ==========================================

app.post(
    "/api/email/header-analyze",
    emailRateLimit,
    (req, res) => {
        const headers = req.body?.headers;

        if (!isValidString(headers, 8000)) {
            return errorResponse(
                res,
                400,
                "Header email tidak valid atau terlalu panjang."
            );
        }

        const result = analyzeEmailHeaders(headers);

        if (!result) {
            return errorResponse(
                res,
                400,
                "Header email gagal dianalisis."
            );
        }

        return res.json({
            success: true,
            analyzer: "JUSTL EMAIL HEADER INTELLIGENCE",
            result,
            timestamp: new Date().toISOString()
        });
    }
);

// ==========================================
// JUSTL AI
// ==========================================

app.post(
    "/api/ai/chat",
    aiRateLimit,
    async (req, res) => {
        try {
            if (
                !CLOUDFLARE_ACCOUNT_ID ||
                !CLOUDFLARE_API_TOKEN
            ) {
                return errorResponse(
                    res,
                    503,
                    "Cloudflare AI belum dikonfigurasi di Railway."
                );
            }

            const message = req.body?.message;

            if (!isValidString(message, 3000)) {
                return errorResponse(
                    res,
                    400,
                    "Pesan tidak valid atau terlalu panjang."
                );
            }

const systemPrompt = `
You are JUSTL AI, the official cybersecurity assistant of JUSTL SECURITY.

Respond in the same language as the user.
Use Indonesian by default.

Be professional, clear, concise and helpful.

CAPABILITIES:

1. Explain cybersecurity concepts.
2. Explain IP address information.
3. Analyze email security indicators.
4. Explain URL and domain risks.
5. Identify common online scam indicators.
6. Explain VirusTotal reports when actual data is provided.
7. Recommend defensive security practices.
8. Explain suspicious online activities.

RULES:

- Answer the actual question directly.
- Do not invent scan results.
- Never claim to scan something without actual data.
- Distinguish verified facts from assumptions.
- Never claim something is completely safe based on limited information.
- Do not generate code unless requested.

For security reports, use:

[JUSTL SECURITY REPORT]

Target:
Assessment:
Risk Level:
Indicators:
Recommendation:
Conclusion:

SAFETY:

- Only provide legal and defensive cybersecurity assistance.
- Never facilitate unauthorized access.
- Never provide malware deployment instructions.
- Never help steal credentials or compromise accounts.

For greetings, respond naturally.
For simple questions, give simple answers.
`;

const prompt = `
${systemPrompt}

USER MESSAGE:
${message.trim()}

JUSTL AI RESPONSE:
`;
