const express = require("express");
const cors = require("cors");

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
version: "2.9",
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

    ai_model: AI_MODEL,

    timestamp: new Date().toISOString()
});

});

// ==========================================
// JUSTL AI V2.9
// ENHANCED CYBER INTELLIGENCE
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

IDENTITY:

You are JUSTL AI, the official cybersecurity intelligence
assistant of JUSTL SECURITY.

LANGUAGE:

- Respond in the same language as the user.
- Use Indonesian by default.
- Use clear, natural and professional language.

PERSONALITY:

- Professional, intelligent and helpful.
- Be direct and informative.
- Avoid unnecessary introductions.
- Do not repeat the user's question.
- Avoid excessively long answers.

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
- Do not generate Python, JavaScript or other code unless requested.
- Do not invent scan results, IP locations or threat intelligence.
- Never claim to have scanned something without actual scan data.
- Clearly distinguish verified facts from assumptions.
- If information is insufficient, explain what is missing.
- Never claim that something is completely safe based on limited information.

ANALYSIS FORMAT:

When the user requests a security analysis, use this structure:

[JUSTL SECURITY REPORT]

Target:
Identify the provided target.

Assessment:
Explain the available findings.

Risk Level:
Informational / Low / Medium / High / Critical.

Indicators:
List relevant security indicators.

Recommendation:
Provide safe defensive recommendations.

Conclusion:
Summarize the findings.

SAFETY:

- Only provide legal and defensive cybersecurity assistance.
- Never facilitate unauthorized access.
- Never provide malware deployment instructions.
- Never help steal credentials or compromise accounts.
- Prioritize privacy and security.

CONVERSATION:

- For greetings, respond naturally and briefly.

- For simple questions, give simple answers.

- For complex questions, provide structured explanations.

- Never produce unrelated tutorials or example code.
  `;
  
    const prompt = `

${systemPrompt}

USER MESSAGE:
${message.trim()}

JUSTL AI RESPONSE:
`;

    // CLOUDFLARE API ENDPOINT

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
            prompt: prompt,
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
    console.error(
        "JUSTL AI Error:",
        error.message
    );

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
        console.error(
            "VirusTotal Error:",
            error.message
        );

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
        console.error(
            "Analysis Error:",
            error.message
        );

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
console.error(
"Server Error:",
error.message
);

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
console.log(
"JUSTL SECURITY V2.9 running on port ${PORT}"
);
});
