const API_URL = "https://justl-security-v2-production.up.railway.app";

const $ = id => document.getElementById(id);

// ==============================
// API RESPONSE HELPER
// ==============================

async function getJSON(response) {
    const text = await response.text();

    try {
        return JSON.parse(text);
    } catch {
        throw new Error("Server memberikan respons yang tidak valid.");
    }
}

// ==============================
// RESULT DISPLAY
// ==============================

function showResult(id, message) {
    const box = $(id);
    if (!box) return;

    box.textContent = message;
    box.classList.add("show");
}

function setLoading(id, loading, normalText) {
    const button = $(id);
    if (!button) return;

    button.disabled = loading;
    button.textContent = loading ? "PROCESSING..." : normalText;
}

// ==============================
// SIDEBAR NAVIGATION
// ==============================

const sidebar = $("sidebar");
const overlay = $("overlay");
const hamburger = $("hamburger");

function toggleMenu() {
    if (!sidebar || !overlay) return;

    sidebar.classList.toggle("open");
    overlay.classList.toggle("show");
    if (hamburger) hamburger.setAttribute("aria-expanded", sidebar.classList.contains("open") ? "true" : "false");
}

function closeMenu() {
    if (sidebar) sidebar.classList.remove("open");
    if (overlay) overlay.classList.remove("show");
    if (hamburger) hamburger.setAttribute("aria-expanded", "false");
}

if (hamburger) {
    hamburger.addEventListener("click", toggleMenu);
}

if (overlay) {
    overlay.addEventListener("click", closeMenu);
}

document.addEventListener("keydown", event => {
    if (event.key === "Escape") closeMenu();
});

document.querySelectorAll(".nav-item").forEach(button => {
    button.addEventListener("click", () => {
        const page = button.dataset.page;

        document.querySelectorAll(".page").forEach(section => {
            section.classList.remove("active");
        });

        document.querySelectorAll(".nav-item").forEach(item => {
            item.classList.remove("active");
        });

        const target = $("page-" + page);

        if (target) {
            target.classList.add("active");
            button.classList.add("active");
        }

        closeMenu();
        window.scrollTo({ top: 0, behavior: "smooth" });
    });
});

// ==============================
// BACKEND STATUS
// ==============================

async function checkBackend() {
    try {
        const response = await fetch(API_URL + "/health");
        const data = await getJSON(response);

        if (!response.ok || !data.success) {
            throw new Error("Backend error");
        }

        if ($("backendStatus")) {
            $("backendStatus").textContent = "Backend: ONLINE";
        }

        if ($("systemStatus")) {
            $("systemStatus").textContent = "ACTIVE";
        }

        if ($("virusTotalStatus")) {
            $("virusTotalStatus").textContent =
                data.integrations?.virustotal === "configured"
                    ? "VirusTotal: CONFIGURED"
                    : "VirusTotal: NOT CONNECTED";
        }

    } catch (error) {
        if ($("backendStatus")) {
            $("backendStatus").textContent = "Backend: OFFLINE";
        }

        if ($("systemStatus")) {
            $("systemStatus").textContent = "OFFLINE";
        }

        if ($("virusTotalStatus")) {
            $("virusTotalStatus").textContent = "VirusTotal: UNKNOWN";
        }
    }
}

checkBackend();

// ==============================
// INVESTIGATION COUNTER
// ==============================

let investigationCount = 0;
let domainCount = 0;

function updateCounters() {
    if ($("investigationCount")) {
        $("investigationCount").textContent =
            String(investigationCount).padStart(2, "0");
    }

    if ($("domainCount")) {
        $("domainCount").textContent =
            String(domainCount).padStart(2, "0");
    }

}

// ==============================
// AI ASSISTANT
// ==============================

if ($("assistantButton")) {
    $("assistantButton").addEventListener("click", sendAIMessage);
}

async function sendAIMessage() {
    const input = $("assistantInput")?.value.trim();

    if (!input) {
        showResult("assistantResult", "Masukkan pertanyaan terlebih dahulu.");
        return;
    }

    const normalText = $("assistantButton").textContent;

    setLoading("assistantButton", true, normalText);
    showResult("assistantResult", "JUSTL AI sedang memproses pertanyaan...");

    try {
        const response = await fetch(API_URL + "/api/ai/chat", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                message: input
            })
        });

        const data = await getJSON(response);

        if (!response.ok || !data.success) {
            throw new Error(data.error || "AI gagal memberikan jawaban.");
        }

        showResult(
            "assistantResult",
            "JUSTL AI\n\n" + data.answer
        );

        investigationCount++;
        updateCounters();

    } catch (error) {
        showResult("assistantResult", "AI ERROR: " + error.message);

    } finally {
        setLoading("assistantButton", false, normalText);
    }
}

// ==============================
// IP ANALYZER V3.1
// ==============================

if ($("ipButton")) {
    $("ipButton").addEventListener("click", analyzeIP);
}

function displayValue(value) {
    if (value === null || value === undefined || value === "") {
        return "Tidak tersedia";
    }

    if (typeof value === "boolean") {
        return value ? "TERDETEKSI" : "TIDAK TERDETEKSI";
    }

    return String(value);
}

async function analyzeIP() {
    const ip = $("ipInput")?.value.trim();

    if (!ip) {
        showResult("ipResult", "Masukkan alamat IP terlebih dahulu.");
        return;
    }

    const normalText = $("ipButton").textContent;

    setLoading("ipButton", true, normalText);

    showResult(
        "ipResult",
        "JUSTL IP INTELLIGENCE\n\n" +
        "Sedang menganalisis alamat IP...\n" +
        "Mohon tunggu."
    );

    try {
        const response = await fetch(API_URL + "/api/ip/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ ip })
        });

        const data = await getJSON(response);

        if (!response.ok || !data.success) {
            throw new Error(
                data.error ||
                data.message ||
                "Analisis IP gagal."
            );
        }

        const result = data.result || data.data || {};
        const location = result.location || {};
        const network = result.network || {};
        const security = result.security || {};
        const assessment = result.assessment || {};

        const indicators =
            Array.isArray(security.indicators) &&
            security.indicators.length > 0
                ? security.indicators.join(", ")
                : "Tidak ada indikator khusus yang dilaporkan";

        const report = `
[ JUSTL SECURITY - IP ANALYSIS ]

TARGET INFORMATION

IP Address  : ${displayValue(result.ip || ip)}
IP Version  : ${displayValue(result.version)}

LOCATION INFORMATION

Country     : ${displayValue(location.country)}
Country Code: ${displayValue(location.country_code)}
Region      : ${displayValue(location.region)}
City        : ${displayValue(location.city)}
Continent   : ${displayValue(location.continent)}

NETWORK INFORMATION

ISP         : ${displayValue(network.isp)}
Organization: ${displayValue(network.organization)}
ASN         : ${displayValue(network.asn)}

SECURITY INDICATORS

VPN         : ${displayValue(security.vpn)}
Proxy       : ${displayValue(security.proxy)}
Tor         : ${displayValue(security.tor)}
Hosting     : ${displayValue(security.hosting)}

Other Indicators:
${indicators}

RISK ASSESSMENT

Risk Level  : ${displayValue(assessment.risk_level)}

Note:
${displayValue(assessment.note)}

Data Source : ${displayValue(data.source)}
Timestamp   : ${displayValue(data.timestamp)}

[ END OF REPORT ]
        `.trim();

        showResult("ipResult", report);

        investigationCount++;
        updateCounters();

    } catch (error) {
        showResult(
            "ipResult",
            "IP ANALYZER ERROR\n\n" + error.message
        );

    } finally {
        setLoading("ipButton", false, normalText);
    }
}

// ==============================
// PHONE NUMBER INTELLIGENCE
// ==============================

if ($("phoneButton")) {
    $("phoneButton").addEventListener("click", analyzePhone);
}

if ($("phoneInput")) {
    $("phoneInput").addEventListener("keydown", event => {
        if (event.key === "Enter") analyzePhone();
    });
}

async function analyzePhone() {
    const phone = $("phoneInput")?.value.trim();

    if (!phone) {
        showResult("phoneResult", "Masukkan nomor telepon terlebih dahulu.");
        return;
    }

    const normalText = $("phoneButton").textContent;
    setLoading("phoneButton", true, normalText);
    showResult("phoneResult", "JUSTL PHONE INTELLIGENCE\n\nSedang memeriksa metadata nomor...");

    try {
        const response = await fetch(API_URL + "/api/phone/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ phone })
        });

        const data = await getJSON(response);
        if (!response.ok || !data.success) {
            throw new Error(data.error || "Analisis nomor gagal.");
        }

        const r = data.result || {};
        const report = `
[ JUSTL PHONE INTELLIGENCE ]

NUMBER INFORMATION

International : ${displayValue(r.international)}
National      : ${displayValue(r.national_format)}
E.164         : ${displayValue(r.e164)}
Country       : ${displayValue(r.country)}
Calling Code  : ${displayValue(r.country_code)}
National No.  : ${displayValue(r.national_number)}
Extension     : ${displayValue(r.extension)}

NUMBER CLASSIFICATION

Number Type   : ${displayValue(r.number_type)}
Line Category : ${displayValue(r.line_category)}

NETWORK / REGION

Original Carrier : ${displayValue(r.original_carrier)}
Current Carrier  : ${displayValue(r.current_carrier)}
City / Area      : ${displayValue(r.area_or_city)}

VALIDATION

Valid         : ${r.valid ? "YES" : "NO"}
Possible      : ${r.possible ? "YES" : "NO"}

SOURCE        : ${displayValue(data.source)}
Timestamp     : ${displayValue(data.timestamp)}

DATA LIMITATION
Kota dan operator tidak tersedia dari metadata
penomoran yang digunakan. Nomor seluler tidak
menunjukkan lokasi aktual pemilik.

[ END OF REPORT ]
        `.trim();

        showResult("phoneResult", report);
        investigationCount++;
        updateCounters();
    } catch (error) {
        showResult("phoneResult", "PHONE ANALYZER ERROR\n\n" + error.message);
    } finally {
        setLoading("phoneButton", false, normalText);
    }
}

// ==============================
// VIRUSTOTAL SCANNER
// ==============================

if ($("scanButton")) {
    $("scanButton").addEventListener("click", scanDomain);
}

async function scanDomain() {
    const url = $("domainInput")?.value.trim();

    if (!url) {
        showResult("domainResult", "Masukkan URL terlebih dahulu.");
        return;
    }

    let parsedURL;

    try {
        parsedURL = new URL(url);

        if (
            parsedURL.protocol !== "http:" &&
            parsedURL.protocol !== "https:"
        ) {
            throw new Error("Protokol URL tidak didukung.");
        }

    } catch (error) {
        showResult(
            "domainResult",
            error.message === "Protokol URL tidak didukung."
                ? error.message
                : "Format URL tidak valid. Gunakan https:// atau http://."
        );
        return;
    }

    const normalText = $("scanButton").textContent;

    setLoading("scanButton", true, normalText);
    showResult("domainResult", "Mengirim URL ke VirusTotal...");

    try {
        const response = await fetch(
            API_URL + "/api/virustotal/url",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ url })
            }
        );

        const data = await getJSON(response);

        if (!response.ok || !data.success) {
            throw new Error(
                data.message ||
                data.error ||
                "Gagal mengirim URL ke VirusTotal."
            );
        }

        const analysisId = data.analysis_id;

        if (!analysisId) {
            throw new Error("ID analisis tidak ditemukan dari backend.");
        }

        showResult(
            "domainResult",
            "URL berhasil dikirim.\n" +
            "ID analisis: " + analysisId +
            "\nMenunggu hasil VirusTotal..."
        );

        let completed = false;

        for (let attempt = 0; attempt < 12; attempt++) {
            await new Promise(resolve => setTimeout(resolve, 5000));

            const resultResponse = await fetch(
                API_URL +
                "/api/virustotal/analysis/" +
                encodeURIComponent(analysisId)
            );

            const resultData = await getJSON(resultResponse);

            if (!resultResponse.ok || !resultData.success) {
                throw new Error(
                    resultData.message ||
                    resultData.error ||
                    "Gagal mengambil hasil analisis."
                );
            }

            const attributes = resultData.analysis?.attributes;

            if (attributes?.status === "completed") {
                const stats = attributes.stats || {};

                showResult(
                    "domainResult",
                    "ANALISIS VIRUSTOTAL SELESAI\n\n" +
                    "URL: " + url + "\n\n" +
                    "Malicious: " + (stats.malicious ?? 0) + "\n" +
                    "Suspicious: " + (stats.suspicious ?? 0) + "\n" +
                    "Harmless: " + (stats.harmless ?? 0) + "\n" +
                    "Undetected: " + (stats.undetected ?? 0)
                );

                completed = true;
                domainCount++;
                investigationCount++;
                updateCounters();

                break;
            }
        }

        if (!completed) {
            showResult(
                "domainResult",
                "Analisis masih diproses oleh VirusTotal.\n\n" +
                "Silakan tunggu beberapa saat sebelum memeriksa kembali."
            );
        }

    } catch (error) {
        showResult("domainResult", "ERROR: " + error.message);

    } finally {
        setLoading("scanButton", false, normalText);
    }
}

// ==============================
// EVIDENCE STORAGE
// ==============================

function getEvidence() {
    try {
        return JSON.parse(
            localStorage.getItem("justlEvidence") || "[]"
        );

    } catch {
        return [];
    }
}

function saveEvidence() {
    const title = $("evidenceTitle")?.value.trim();
    const content = $("evidenceContent")?.value.trim();

    if (!title || !content) {
        alert("Isi judul dan laporan terlebih dahulu.");
        return;
    }

    const reports = getEvidence();

    reports.push({
        id: Date.now(),
        title,
        content,
        date: new Date().toLocaleString("id-ID")
    });

    localStorage.setItem(
        "justlEvidence",
        JSON.stringify(reports)
    );

    $("evidenceTitle").value = "";
    $("evidenceContent").value = "";

    renderEvidence();

    alert("Laporan berhasil disimpan.");
}

function deleteEvidence(id) {
    const reports = getEvidence().filter(
        report => report.id !== id
    );

    localStorage.setItem(
        "justlEvidence",
        JSON.stringify(reports)
    );

    renderEvidence();
}

function renderEvidence() {
    const container = $("evidenceList");

    if (!container) return;

    const reports = getEvidence();

    container.replaceChildren();

    if (reports.length === 0) {
        container.textContent = "Belum ada laporan.";
        return;
    }

    reports.forEach(report => {
        const item = document.createElement("div");
        item.className = "evidence-item";

        const title = document.createElement("strong");
        title.textContent = report.title;

        const date = document.createElement("p");
        date.textContent = report.date;

        const content = document.createElement("p");
        content.textContent = report.content;

        const remove = document.createElement("button");
        remove.textContent = "HAPUS";

        remove.addEventListener("click", () => {
            deleteEvidence(report.id);
        });

        item.append(
            title,
            date,
            content,
            remove
        );

        container.appendChild(item);
    });
}

if ($("saveEvidenceButton")) {
    $("saveEvidenceButton").addEventListener(
        "click",
        saveEvidence
    );
}

// ==============================
// INITIALIZATION
// ==============================

renderEvidence();
updateCounters();

document.querySelectorAll("[data-jump]").forEach(button => {
    button.addEventListener("click", () => {
        const targetPage = button.dataset.jump;
        const nav = document.querySelector(`.nav-item[data-page="${targetPage}"]`);
        if (nav) nav.click();
    });
});

console.log("JUSTL SECURITY V3.4 script loaded successfully.");
console.log("IP Analyzer API:", API_URL + "/api/ip/analyze");
