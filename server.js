const express = require("express");
const cors = require("cors");
const net = require("node:net");
const { parsePhoneNumberFromString } = require("libphonenumber-js");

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
const phoneRateLimit = createRateLimiter(10);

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
// HEALTH CHECK
// ==========================================

app.get("/health", (req, res) => {
res.json({
success: true,
system: "JUSTL SECURITY",
version: "3.4",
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
        phone_analyzer: "available"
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
// PHONE NUMBER INTELLIGENCE V3.4
// Metadata penomoran publik, bukan identifikasi pribadi.
// ==========================================

app.post("/api/phone/analyze", phoneRateLimit, (req, res) => {
    try {
        const input = req.body?.phone;

        if (typeof input !== "string" || !input.trim() || input.length > 40) {
            return res.status(400).json({
                success: false,
                error: "Masukkan nomor telepon dengan format yang benar."
            });
        }

        const phone = parsePhoneNumberFromString(input.trim());

        if (!phone) {
            return res.status(400).json({
                success: false,
                error: "Nomor tidak dapat dikenali. Gunakan format internasional, misalnya +628123456789."
            });
        }

        const numberType = phone.getType() || "Tidak diketahui";
        const nationalNumber = phone.nationalNumber || "";
        const result = {
            international: phone.formatInternational(),
            national_format: phone.formatNational(),
            e164: phone.number,
            country: phone.country || "Tidak tersedia",
            country_code: "+" + phone.countryCallingCode,
            national_number: nationalNumber || "Tidak tersedia",
            number_type: numberType,
            line_category: numberType === "MOBILE" ? "Nomor seluler" :
                numberType === "FIXED_LINE" ? "Telepon tetap" :
                numberType === "FIXED_LINE_OR_MOBILE" ? "Telepon tetap / seluler" :
                numberType === "TOLL_FREE" ? "Bebas biaya" :
                numberType === "PREMIUM_RATE" ? "Tarif premium" :
                numberType === "VOIP" ? "VoIP" :
                numberType === "PERSONAL_NUMBER" ? "Nomor personal" :
                "Tidak dapat diklasifikasikan",
            extension: phone.ext || "Tidak ada",
            area_or_city: "Tidak tersedia dari metadata nomor ini",
            original_carrier: "Tidak tersedia dari sumber metadata",
            current_carrier: "Tidak dapat diverifikasi",
            valid: phone.isValid(),
            possible: phone.isPossible()
        };

        return res.json({
            success: true,
            analyzer: "JUSTL PHONE INTELLIGENCE",
            result,
            source: "libphonenumber-js",
            timestamp: new Date().toISOString(),
            notice: "Metadata pola penomoran. Operator asal/terkini, kota, lokasi aktual, dan identitas pemilik tidak tersedia dari sumber ini."
        });
    } catch (error) {
        console.error("Phone Analyzer Error:", error.message);
        return res.status(500).json({
            success: false,
            error: "Terjadi kesalahan saat menganalisis nomor."
        });
    }
});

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

        return res.status(502).json({
            success: false,
            error: `Cloudflare AI gagal (HTTP ${response.status}): ${cloudflareErrors}`
        });
    }

    const answer = data.result?.response;

    if (
        typeof answer !== "string" ||
        !answer.trim()
    ) {
        return res.status(502).json({
            success: false,
            error: "Cloudflare AI tidak memberikan jawaban."
        });
    }

    console.log("JUSTL AI: Response successful.");

    return res.json({
        success: true,
        answer: answer.trim(),
        model: AI_MODEL
    });

} catch (error) {
    console.error("JUSTL AI Error:", error.message);

    return res.status(
        error.name === "TimeoutError" ? 504 : 502
    ).json({
        success: false,
        error: error.name === "TimeoutError"
            ? "Koneksi ke Cloudflare AI mengalami timeout."
            : "Gagal menghubungi Cloudflare AI."
    });
}

});

// ==========================================
// VIRUSTOTAL URL SCANNER
// ==========================================

app.post(
"/api/virustotal/url",
scanRateLimit,
async (req, res) => {
try {
const inputURL = req.body?.url;

        if (
            typeof inputURL !== "string" ||
            inputURL.length > 2048
        ) {
            return res.status(400).json({
                success: false,
                error: "Invalid URL."
            });
        }

        let parsed;

        try {
            parsed = new URL(inputURL);
        } catch {
            return res.status(400).json({
                success: false,
                error: "Invalid URL format."
            });
        }

        if (
            !["http:", "https:"].includes(parsed.protocol) ||
            parsed.username ||
            parsed.password
        ) {
            return res.status(400).json({
                success: false,
                error: "Only HTTP/HTTPS URLs are accepted."
            });
        }

        const body = new URLSearchParams();
        body.set("url", parsed.href);

        const data = await virusTotalRequest(
            "https://www.virustotal.com/api/v3/urls",
            {
                method: "POST",

                headers: {
                    "Content-Type":
                        "application/x-www-form-urlencoded"
                },

                body
            }
        );

        const analysisId = data?.data?.id;

        if (!analysisId) {
            return res.status(502).json({
                success: false,
                error: "Analysis ID not returned."
            });
        }

        return res.json({
            success: true,
            message: "URL submitted successfully.",
            analysis_id: analysisId,
            status: data?.data?.attributes?.status || "queued"
        });

    } catch (error) {
        console.error("VirusTotal Error:", error.message);

        return res.status(
            error.status === 429 ? 429 :
            error.status === 503 ? 503 : 502
        ).json({
            success: false,
            error: error.message
        });
    }
}

);

// ==========================================
// GET VIRUSTOTAL ANALYSIS
// ==========================================

app.get(
"/api/virustotal/analysis/:id",
analysisRateLimit,
async (req, res) => {
try {
const id = req.params.id;

        if (!/^[A-Za-z0-9_-]{1,150}$/.test(id)) {
            return res.status(400).json({
                success: false,
                error: "Invalid analysis ID."
            });
        }

        const data = await virusTotalRequest(
            "https://www.virustotal.com/api/v3/analyses/" +
            encodeURIComponent(id)
        );

        if (!data?.data?.attributes) {
            return res.status(502).json({
                success: false,
                error: "Analysis data unavailable."
            });
        }

        return res.json({
            success: true,
            analysis: data.data
        });

    } catch (error) {
        console.error("Analysis Error:", error.message);

        return res.status(
            error.status === 429 ? 429 :
            error.status === 503 ? 503 : 502
        ).json({
            success: false,
            error: error.message
        });
    }
}

);

// ==========================================
// UNKNOWN ROUTES
// ==========================================

app.use((req, res) => {
res.status(404).json({
success: false,
error: "Endpoint not found."
});
});

// ==========================================
// GLOBAL ERROR HANDLER
// ==========================================

app.use((error, req, res, next) => {
console.error("Server Error:", error.message);

if (res.headersSent) {
    return next(error);
}

res.status(500).json({
    success: false,
    error: "Internal server error."
});

});

// ==========================================
// START SERVER
// ==========================================

app.listen(PORT, () => {
console.log("JUSTL SECURITY V3.4 running on port ${PORT}");
});
