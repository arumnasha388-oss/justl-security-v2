const express = require("express");
const cors = require("cors");

const app = express();
const PORT = process.env.PORT || 3000;

const FRONTEND_ORIGIN =
"https://arumnasha388-oss.github.io";

const VIRUSTOTAL_API_KEY = process.env.VIRUSTOTAL_API_KEY;
const APP_ACCESS_TOKEN = process.env.APP_ACCESS_TOKEN;

app.use(cors({
origin: FRONTEND_ORIGIN,
methods: ["GET", "POST", "OPTIONS"],
allowedHeaders: ["Content-Type", "Authorization"]
}));

app.use(express.json({ limit: "10kb" }));

// Basic request limiter: maximum 4 requests per minute.
const requests = new Map();

function rateLimit(req, res, next) {
const now = Date.now();
const key = req.ip;
const windowMs = 60 * 1000;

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

// Private API authentication.
function authenticate(req, res, next) {
if (!APP_ACCESS_TOKEN) {
return res.status(503).json({
success: false,
error: "API authentication is not configured."
});
}

const authorization = req.headers.authorization || "";
const token = authorization.startsWith("Bearer ")
? authorization.slice(7)
: "";

if (token !== APP_ACCESS_TOKEN) {
return res.status(401).json({
success: false,
error: "Unauthorized."
});
}

next();
}

// Health endpoint.
app.get("/health", (req, res) => {
res.json({
success: true,
system: "JUSTL SECURITY",
version: "2.3",
backend: "online",
integrations: {
virustotal: VIRUSTOTAL_API_KEY
? "configured"
: "not_connected"
},
timestamp: new Date().toISOString()
});
});

// VirusTotal URL analysis.
app.post(
"/api/virustotal/url",
authenticate,
rateLimit,
async (req, res) => {
try {
if (!VIRUSTOTAL_API_KEY) {
return res.status(503).json({
success: false,
error: "VirusTotal API is not connected."
});
}

  const target = req.body.url;

  if (
    typeof target !== "string" ||
    target.length > 2048
  ) {
    return res.status(400).json({
      success: false,
      error: "Invalid URL."
    });
  }

  let parsed;

  try {
    parsed = new URL(target);
  } catch {
    return res.status(400).json({
      success: false,
      error: "URL format is invalid."
    });
  }

  if (
    !["http:", "https:"].includes(parsed.protocol) ||
    parsed.username ||
    parsed.password
  ) {
    return res.status(400).json({
      success: false,
      error: "Only public HTTP/HTTPS URLs are accepted."
    });
  }

  const body = new URLSearchParams();
  body.set("url", parsed.href);

  const response = await fetch(
    "https://www.virustotal.com/api/v3/urls",
    {
      method: "POST",
      headers: {
        "x-apikey": VIRUSTOTAL_API_KEY,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body
    }
  );

  const data = await response.json();

  if (!response.ok) {
    return res.status(response.status === 429 ? 429 : 502).json({
      success: false,
      error: "VirusTotal request failed.",
      details: data.error?.message || "External API error."
    });
  }

  return res.json({
    success: true,
    message: "URL submitted to VirusTotal.",
    analysis_id: data.data.id,
    status: data.data.attributes.status
  });

} catch (error) {
  return res.status(500).json({
    success: false,
    error: "Internal server error."
  });
}

}
);

// VirusTotal analysis result.
app.get(
"/api/virustotal/analysis/:id",
authenticate,
rateLimit,
async (req, res) => {
try {
if (!VIRUSTOTAL_API_KEY) {
return res.status(503).json({
success: false,
error: "VirusTotal API is not connected."
});
}

  const id = req.params.id;

  if (
    typeof id !== "string" ||
    !/^[A-Za-z0-9_-]{1,150}$/.test(id)
  ) {
    return res.status(400).json({
      success: false,
      error: "Invalid analysis ID."
    });
  }

  const response = await fetch(
    `https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(id)}`,
    {
      headers: {
        "x-apikey": VIRUSTOTAL_API_KEY
      }
    }
  );

  const data = await response.json();

  if (!response.ok) {
    return res.status(response.status === 429 ? 429 : 502).json({
      success: false,
      error: "Unable to retrieve analysis.",
      details: data.error?.message || "External API error."
    });
  }

  return res.json({
    success: true,
    analysis: data.data
  });

} catch {
  return res.status(500).json({
    success: false,
    error: "Internal server error."
  });
}

}
);

app.listen(PORT, () => {
console.log("JUSTL SECURITY API running on port ${PORT}");
});
