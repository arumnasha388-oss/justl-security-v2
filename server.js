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

// Rate limiter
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
error: "Rate limit exceeded."
});
}

recent.push(now);
requests.set(key, recent);

next();
}

// Authentication
function authenticate(req, res, next) {
if (!APP_ACCESS_TOKEN) {
return res.status(503).json({
success: false,
error: "Authentication is not configured."
});
}

const token = (req.headers.authorization || "")
.replace(/^Bearer\s+/i, "");

if (token !== APP_ACCESS_TOKEN) {
return res.status(401).json({
success: false,
error: "Unauthorized."
});
}

next();
}

// Health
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

// URL submission
app.post(
"/api/virustotal/url",
authenticate,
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
    typeof req.body.url !== "string" ||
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

  const response = await fetch(
    "https://www.virustotal.com/api/v3/urls",
    {
      method: "POST",
      headers: {
        "x-apikey": VIRUSTOTAL_API_KEY,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body,
      signal: AbortSignal.timeout(15000)
    }
  );

  const data = await response.json();

  if (!response.ok) {
    return res.status(502).json({
      success: false,
      error: "VirusTotal request failed.",
      status: response.status,
      details: data.error?.message || "External API error."
    });
  }

  res.json({
    success: true,
    message: "URL submitted to VirusTotal.",
    analysis_id: data.data.id,
    status: data.data.attributes.status
  });

} catch {
  res.status(500).json({
    success: false,
    error: "Internal server error."
  });
}

}
);

// Get analysis result
app.get(
"/api/virustotal/analysis/:id",
authenticate,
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

  const response = await fetch(
    `https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(id)}`,
    {
      headers: {
        "x-apikey": VIRUSTOTAL_API_KEY
      },
      signal: AbortSignal.timeout(15000)
    }
  );

  const data = await response.json();

  if (!response.ok) {
    return res.status(502).json({
      success: false,
      error: "Unable to retrieve analysis.",
      status: response.status
    });
  }

  res.json({
    success: true,
    analysis: data.data
  });

} catch {
  res.status(500).json({
    success: false,
    error: "Internal server error."
  });
}

}
);

// Unknown routes
app.use((req, res) => {
res.status(404).json({
success: false,
error: "Endpoint not found."
});
});

app.listen(PORT, () => {
console.log("JUSTL SECURITY API running on port ${PORT}");
});
