const express = require("express");
const cors = require("cors");

const app = express();
const PORT = process.env.PORT || 3000;

const FRONTEND_ORIGIN = "https://arumnasha388-oss.github.io";
const VIRUSTOTAL_API_KEY = process.env.VIRUSTOTAL_API_KEY;

app.set("trust proxy", 1);

app.use(cors({
    origin: FRONTEND_ORIGIN,
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["Content-Type"]
}));

app.use(express.json({ limit: "10kb" }));

// RATE LIMITER
const requests = new Map();

function rateLimit(req, res, next) {
    const now = Date.now();
    const key = req.ip;
    const windowMs = 60000;

    const recent = (requests.get(key) || [])
        .filter(time => now - time < windowMs);

    if (recent.length >= 4) {
        return res.status(429).json({
            success: false,
            error: "Rate limit exceeded. Try again later."
        });
    }

    recent.push(now);
    requests.set(key, recent);

    next();
}

// VIRUSTOTAL REQUEST HELPER
async function virusTotalRequest(url, options = {}) {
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
        throw new Error("Invalid response from VirusTotal.");
    }

    if (!response.ok) {
        console.error(
            "VirusTotal HTTP error:",
            response.status,
            data?.error?.message || "Unknown error"
        );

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
        version: "2.4",
        backend: "online",
        integrations: {
            virustotal: VIRUSTOTAL_API_KEY
                ? "configured"
                : "not_connected"
        },
        timestamp: new Date().toISOString()
    });
});

// VIRUSTOTAL URL SCAN
app.post(
    "/api/virustotal/url",
    rateLimit,
    async (req, res) => {
        try {
            if (!VIRUSTOTAL_API_KEY) {
                return res.status(503).json({
                    success: false,
                    error: "VirusTotal is not connected."
                });
            }

            if (
                typeof req.body?.url !== "string" ||
                req.body.url.length > 2048
            ) {
                return res.status(400).json({
                    success: false,
                    error: "Invalid URL."
                });
            }

            let parsed;

            try {
                parsed = new URL(req.body.url);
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

            // Validate VirusTotal response
            const analysisId = data?.data?.id;

            if (
                typeof analysisId !== "string" ||
                !analysisId
            ) {
                console.error(
                    "VirusTotal returned an unexpected submission response."
                );

                return res.status(502).json({
                    success: false,
                    error: "VirusTotal did not return an analysis ID."
                });
            }

            // Submission response may not contain attributes.
            const analysisStatus =
                data?.data?.attributes?.status || "queued";

            return res.json({
                success: true,
                message: "URL submitted successfully.",
                analysis_id: analysisId,
                status: analysisStatus
            });

        } catch (error) {
            console.error(
                "VirusTotal submission error:",
                error.message
            );

            return res.status(
                error.status === 429 ? 429 : 502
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
    rateLimit,
    async (req, res) => {
        try {
            if (!VIRUSTOTAL_API_KEY) {
                return res.status(503).json({
                    success: false,
                    error: "VirusTotal is not connected."
                });
            }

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
                    error: "Analysis data is not available yet."
                });
            }

            return res.json({
                success: true,
                analysis: data.data
            });

        } catch (error) {
            console.error(
                "VirusTotal analysis error:",
                error.message
            );

            return res.status(
                error.status === 429 ? 429 : 502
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
        `JUSTL SECURITY API running on port ${PORT}`
    );
});
