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
        const key = req.ip;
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

    const data = await response.json();

    if (!response.ok) {
        const error = new Error(
            data?.error?.message || "VirusTotal request failed."
        );

        error.status = response.status;
        throw error;
    }

    return data;
}

// ==========================================
// EMAIL INTELLIGENCE HELPERS
// ==========================================

function validateEmail(email) {
    if (
        typeof email !== "string" ||
        email.length > 254 ||
        email.length < 5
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

async function lookupMX(domain) {
    try {
        const records = await dns.resolveMx(domain);

        return {
            available: true,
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

async function analyzeEmailDomain(domain) {
    const [mx, txt, dmarcTXT] = await Promise.all([
        lookupMX(domain),
        lookupTXT(domain),
        lookupTXT(`_dmarc.${domain}`)
    ]);

    const txtRecords = txt.map(record => record.join(""));
    const dmarcRecords = dmarcTXT.map(record => record.join(""));

    const spf = txtRecords.find(record =>
        record.toLowerCase().startsWith("v=spf1")
    ) || null;

    const dmarc = dmarcRecords.find(record =>
        record.toLowerCase().startsWith("v=dmarc1")
    ) || null;

    return {
        mx,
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

    const getHeader = name => {
        const regex = new RegExp(
            "^" + name + "\\s*:\\s*(.*)$",
            "i"
        );

        const index = lines.findIndex(line => regex.test(line));

        if (index === -1) return null;

        let value = lines[index].replace(regex, "$1").trim();

        for (let i = index + 1; i < lines.length; i++) {
            if (/^\s/.test(lines[i])) {
                value += " " + lines[i].trim();
            } else {
                break;
            }
        }

        return value;
    };

    const received = lines
        .filter(line => /^Received\s*:/i.test(line))
        .map(line => line.replace(/^Received\s*:\s*/i, "").trim());

    const authentication = getHeader("Authentication-Results");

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
        note: "Header email dapat dimanipulasi. Informasi ini bukan bukti identitas atau lokasi pengirim."
    };
}

// ==========================================
// HEALTH CHECK
// ==========================================

app.get("/health", (req, res) => {
    res.json({
        success: true,
        system: "JUSTL SECURITY",
        version: "3.2",
        backend: "online",

        integrations: {
            virustotal: VIRUSTOTAL_API_KEY
                ? "configured"
                : "not_connected",

            cloudflare_ai:
                CLOUDFLARE_ACCOUNT_ID && CLOUDFLARE_API_TOKEN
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
// IP ANALYZER V3.0
// ==========================================

app.post(
    "/api/ip/analyze",
    ipRateLimit,
    async (req, res) => {
        try {
            const inputIP = req.body?.ip;

            if (
                typeof inputIP !== "string" ||
                !inputIP.trim() ||
                inputIP.length > 100
            ) {
                return res.status(400).json({
                    success: false,
                    error: "Masukkan alamat IP yang valid."
                });
            }

            const ip = inputIP.trim();
            const ipVersion = net.isIP(ip);

            if (!ipVersion) {
                return res.status(400).json({
                    success: false,
                    error: "Format alamat IPv4 atau IPv6 tidak valid."
                });
            }

            const response = await fetch(
                `https://ipwho.is/${encodeURIComponent(ip)}`,
                {
                    method: "GET",
                    headers: {
                        "Accept": "application/json"
                    },
                    signal: AbortSignal.timeout(15000)
                }
            );

            if (!response.ok) {
                return res.status(502).json({
                    success: false,
                    error: "Layanan IP intelligence sedang tidak tersedia."
                });
            }

            const data = await response.json();

            if (!data.success) {
                return res.status(400).json({
                    success: false,
                    error: data.message || "IP tidak dapat dianalisis."
                });
            }

            const connection = data.connection || {};
            const security = data.security || {};

            const indicators = [];

            if (security.is_vpn) indicators.push("VPN detected");
            if (security.is_proxy) indicators.push("Proxy detected");
            if (security.is_tor) indicators.push("Tor detected");
            if (security.is_hosting) indicators.push("Hosting provider");

            let riskLevel = "INFORMATIONAL";

            if (security.is_tor || security.is_proxy) {
                riskLevel = "REVIEW REQUIRED";
            } else if (security.is_vpn || security.is_hosting) {
                riskLevel = "LOW";
            }

            return res.json({
                success: true,
                analyzer: "JUSTL IP INTELLIGENCE",

                result: {
                    ip: data.ip,
                    version: ipVersion === 4 ? "IPv4" : "IPv6",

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
            console.error("IP Analyzer Error:", error.message);

            return res.status(
                error.name === "TimeoutError" ? 504 : 502
            ).json({
                success: false,
                error: error.name === "TimeoutError"
                    ? "Koneksi ke layanan IP intelligence mengalami timeout."
                    : "Gagal melakukan analisis IP."
            });
        }
    }
);

// ==========================================
// EMAIL ANALYZER V3.2
// ==========================================

app.post(
    "/api/email/analyze",
    emailRateLimit,
    async (req, res) => {
        try {
            const input = req.body?.email;

            if (
                typeof input !== "string" ||
                !input.trim() ||
                input.length > 254
            ) {
                return res.status(400).json({
                    success: false,
                    error: "Masukkan alamat email yang valid."
                });
            }

            const email = input.trim().toLowerCase();

            if (!validateEmail(email)) {
                return res.status(400).json({
                    success: false,
                    error: "Format alamat email tidak valid."
                });
            }

            const domain = email.split("@")[1];

            const domainInfo = await analyzeEmailDomain(domain);

            const indicators = [];

            if (!domainInfo.mx.available) {
                indicators.push("MX record tidak ditemukan atau tidak dapat diperiksa.");
            }

            if (!domainInfo.spf.found) {
                indicators.push("SPF record tidak ditemukan.");
            }

            if (!domainInfo.dmarc.found) {
                indicators.push("DMARC record tidak ditemukan.");
            }

            const disposable = disposableDomains.has(domain);

            if (disposable) {
                indicators.push("Domain termasuk daftar email sementara yang dikenal.");
            }

            let riskLevel = "LOW";

            if (disposable || !domainInfo.mx.available) {
                riskLevel = "HIGH";
            } else if (
                !domainInfo.spf.found ||
                !domainInfo.dmarc.found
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
                        domain_valid: true
                    },

                    domain_intelligence: {
                        mx: domainInfo.mx,
                        spf: domainInfo.spf,
                        dmarc: domainInfo.dmarc
                    },

                    reputation: {
                        disposable_email: disposable,
                        reputation_check: "Not independently verified"
                    },

                    assessment: {
                        risk_level: riskLevel,
                        indicators,
                        note: "Penilaian berdasarkan indikator teknis yang tersedia, bukan bukti bahwa pemilik email melakukan aktivitas berbahaya."
                    }
                },

                source: "DNS lookup",
                timestamp: new Date().toISOString()
            });

        } catch (error) {
            console.error("Email Analyzer Error:", error.message);

            return res.status(502).json({
                success: false,
                error: "Gagal melakukan analisis email. Silakan coba lagi."
            });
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

        if (
            typeof headers !== "string" ||
            !headers.trim() ||
            headers.length > 8000
        ) {
            return res.status(400).json({
                success: false,
                error: "Header email tidak valid atau terlalu panjang."
            });
        }

        const result = analyzeEmailHeaders(headers);

        if (!result) {
            return res.status(400).json({
                success: false,
                error: "Header email gagal dianalisis."
            });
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
// JUSTL AI V2.9
// ==========================================

app.post("/api/ai/chat", aiRateLimit, async (req, res) => {
    try {
        if (!CLOUDFLARE_ACCOUNT_ID || !CLOUDFLARE_API_TOKEN) {
            return res.status(503).json({
                success: false,
                error: "Cloudflare AI belum dikonfigurasi di Railway."
            });
        }

        const message = req.body?.message;

        if (
            typeof message !== "string" ||
            !message.trim() ||
            message.length > 3000
        ) {
            return res.status(400).json({
                success: false,
                error: "Pesan tidak valid atau terlalu panjang."
            });
        }

        const systemPrompt = `
You are JUSTL AI, the official cybersecurity intelligence assistant of JUSTL SECURITY.

Respond in the same language as the user. Use Indonesian by default.

Be professional, clear, concise and helpful.

CORE CAPABILITIES:

1. Explain cybersecurity concepts.
2. Explain IP address information.
3. Analyze email security indicators.
4. Explain URL and domain risks.
5. Identify common online scam indicators.
6. Explain VirusTotal reports when actual data is provided.
7. Recommend defensive security practices.
8. Explain suspicious online activities.

RESPONSE RULES:

- Answer the actual question directly.
- Do not generate code unless requested.
- Do not invent scan results or threat intelligence.
- Never claim to have scanned something without actual scan data.
- Distinguish verified facts from assumptions.
- Never claim something is completely safe based on limited information.

When a security analysis is requested, use:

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

For greetings, respond naturally and briefly.
For simple questions, give simple answers.
Avoid unrelated tutorials and example code.
`;

        const prompt = `
${systemPrompt}

USER MESSAGE:
${message.trim()}

JUSTL AI RESPONSE:
`;

        const endpoint =
            `https://api.cloudflare.com/client/v4/accounts/` +
            `${CLOUDFLARE_ACCOUNT_ID}/ai/run/${AI_MODEL}`;

        console.log("JUSTL AI: Processing request...");

        const response = await fetch(endpoint, {
            method: "POST",

            headers: {
                "Authorization": `Bearer ${CLOUDFLARE_API_TOKEN}`,
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                prompt,
                max_tokens: 700,
                temperature: 0.5
            }),

            signal: AbortSignal.timeout(60000)
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            const cloudflareErrors = Array.isArray(data.errors)
                ? data.errors.map(item => item.message).join("; ")
                : "Unknown Cloudflare error";

            console.error(
                "Cloudflare AI Error:",
                response.status,
                cloudflareErrors
            );

      
