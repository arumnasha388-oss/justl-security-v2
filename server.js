const express = require("express");
const cors = require("cors");

const app = express();
const PORT = process.env.PORT || 3000;

const FRONTEND_ORIGIN = "https://arumnasha388-oss.github.io";

const VIRUSTOTAL_API_KEY = process.env.VIRUSTOTAL_API_KEY;

const CLOUDFLARE_ACCOUNT_ID = process.env.CLOUDFLARE_ACCOUNT_ID;
const CLOUDFLARE_API_TOKEN = process.env.CLOUDFLARE_API_TOKEN;

const AI_MODEL = "@cf/meta/llama-3.1-8b-instruct";

app.set("trust proxy", 1);

app.use(cors({
    origin: FRONTEND_ORIGIN,
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["Content-Type"]
}));

app.use(express.json({ limit: "10kb" }));

// RATE LIMITER

const requests = new Map();

function createRateLimiter(maxRequests) {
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

// VIRUSTOTAL HELPER

async function virusTotalRequest(url, options = {}) {
    if (!VIRUSTOTAL_API_KEY) {
        const error = new Error("VirusTotal API key is not configured.");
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

// HEALTH CHECK

app.get("/health", (req, res) => {
    res.json({
        success: true,
        system: "JUSTL SECURITY",
        version: "2.6",
        backend: "online",

        integrations: {
            virustotal: VIRUSTOTAL_API_KEY
                ? "configured"
                : "not_connected",

            cloudflare_ai:
                CLOUDFLARE_ACCOUNT_ID && CLOUDFLARE_API_TOKEN
                    ? "configured"
                    : "not_connected"
        },

        timestamp: new Date().toISOString()
    });
});

// CLOUDFLARE AI ASSISTANT

app.post(
    "/api/ai/chat",
    aiRateLimit,
    async (req, res) => {
        try {
            if (!CLOUDFLARE_ACCOUNT_ID || !CLOUDFLARE_API_TOKEN) {
                return res.status(503).json({
                    success: false,
                    error: "Cloudflare AI belum dikonfigurasi."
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

            const prompt = `
You are JUSTL AI, an assistant for digital security education.

Your responsibilities:
- Explain cybersecurity concepts.
- Help users understand security risks.
- Explain IP, email, URL and domain analysis.
- Help identify possible online scams.
- Recommend safe defensive security practices.
- Answer clearly and politely in Indonesian when the user uses Indonesian.

Safety rules:
- Only assist with legal and defensive cybersecurity.
- Never help steal passwords, attack systems, deploy malware,
  bypass security, or access accounts without permission.
- Do not claim to have scanned anything unless actual scan data
  was provided.
- Clearly explain uncertainty.

User question:
${message.trim()}
`;

            const endpoint =
                `https://api.cloudflare.com/client/v4/accounts/` +
                `${CLOUDFLARE_ACCOUNT_ID}/ai/run/` +
                encodeURIComponent(AI_MODEL);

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
                console.error(
                    "Cloudflare AI error:",
                    response.status,
                    data.errors || "Unknown error"
                );

                return res.status(
                    response.status === 429 ? 429 : 502
                ).json({
                    success: false,
                    error: "AI gagal memproses pesan. Periksa konfigurasi atau kuota Cloudflare."
                });
            }

            const answer = data.result?.response;

            if (typeof answer !== "string" || !answer.trim()) {
                return res.status(502).json({
                    success: false,
                    error: "AI tidak memberikan jawaban."
                });
            }

            return res.json({
                success: true,
                answer: answer.trim(),
                model: AI_MODEL
            });

        } catch (error) {
            console.error("AI Assistant error:", error.message);

            return res.status(
                error.name === "TimeoutError" ? 504 : 502
            ).json({
                success: false,
                error: "Terjadi masalah saat menghubungi AI."
            });
        }
    }
);

// VIRUSTOTAL URL SCAN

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
            console.error("VirusTotal error:", error.message);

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

// GET VIRUSTOTAL ANALYSIS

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
            console.error("Analysis error:", error.message);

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

// UNKNOWN ROUTES

app.use((req, res) => {
    res.status(404).json({
        success: false,
        error: "Endpoint not found."
    });
});

// GLOBAL ERROR HANDLER

app.use((error, req, res, next) => {
    console.error("Server error:", error.message);

    if (res.headersSent) {
        return next(error);
    }

    res.status(500).json({
        success: false,
        error: "Internal server error."
    });
});

// START SERVER

app.listen(PORT, () => {
    console.log(
        `JUSTL SECURITY V2.6 running on port ${PORT}`
    );
});
