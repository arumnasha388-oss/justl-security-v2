const API_URL = "https://justl-security-v2-production.up.railway.app";

const $ = id => document.getElementById(id);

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
    sidebar.classList.toggle("open");
    overlay.classList.toggle("show");
}

function closeMenu() {
    sidebar.classList.remove("open");
    overlay.classList.remove("show");
}

hamburger.addEventListener("click", toggleMenu);
overlay.addEventListener("click", closeMenu);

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
        if (!response.ok) throw new Error("Backend error");

        const data = await response.json();

        $("backendStatus").textContent = "Backend: ONLINE";
        $("systemStatus").textContent = "ACTIVE";
        $("virusTotalStatus").textContent =
            data.integrations?.virustotal === "configured"
                ? "VirusTotal: CONFIGURED"
                : "VirusTotal: NOT CONNECTED";
    } catch (error) {
        $("backendStatus").textContent = "Backend: OFFLINE";
        $("systemStatus").textContent = "OFFLINE";
        $("virusTotalStatus").textContent = "VirusTotal: UNKNOWN";
    }
}

checkBackend();

// ==============================
// INVESTIGATION COUNTER
// ==============================

let investigationCount = 0;
let domainCount = 0;
let scamCount = 0;

function updateCounters() {
    $("investigationCount").textContent =
        String(investigationCount).padStart(2, "0");

    $("domainCount").textContent =
        String(domainCount).padStart(2, "0");

    $("scamCount").textContent =
        String(scamCount).padStart(2, "0");
}

// ==============================
// AI ASSISTANT
// ==============================

$("assistantButton").addEventListener("click", () => {
    const input = $("assistantInput").value.trim();

    if (!input) {
        showResult("assistantResult", "Masukkan pertanyaan terlebih dahulu.");
        return;
    }

    showResult(
        "assistantResult",
        "Analisis otomatis AI belum terhubung. Teks berhasil diterima, tetapi hasil analisis belum tersedia."
    );

    investigationCount++;
    updateCounters();
});

// ==============================
// IP ANALYZER
// ==============================

$("ipButton").addEventListener("click", async () => {
    const ip = $("ipInput").value.trim();

    if (!ip) {
        showResult("ipResult", "Masukkan alamat IP terlebih dahulu.");
        return;
    }

    const validIP = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

    if (!validIP.test(ip)) {
        showResult("ipResult", "Format IPv4 tidak valid.");
        return;
    }

    showResult(
        "ipResult",
        "Alamat IP valid secara format. Data lokasi dan reputasi belum terhubung ke layanan pemeriksaan."
    );

    investigationCount++;
    updateCounters();
});

// ==============================
// EMAIL ANALYZER
// ==============================

$("emailButton").addEventListener("click", () => {
    const email = $("emailInput").value.trim();

    if (!email) {
        showResult("emailResult", "Masukkan alamat email.");
        return;
    }

    const validEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    showResult(
        "emailResult",
        validEmail.test(email)
            ? "Format email valid. Reputasi dan keamanan email belum diperiksa."
            : "Format email tidak valid."
    );

    investigationCount++;
    updateCounters();
});

// ==============================
// USERNAME SEARCH
// ==============================

$("usernameButton").addEventListener("click", () => {
    const username = $("usernameInput").value.trim();

    if (!username) {
        showResult("usernameResult", "Masukkan username.");
        return;
    }

    showResult(
        "usernameResult",
        "Username diterima: " + username +
        "\nPencarian lintas platform belum terhubung ke sumber data."
    );

    investigationCount++;
    updateCounters();
});

// ==============================
// VIRUSTOTAL SCANNER
// ==============================

$("scanButton").addEventListener("click", scanDomain);

async function scanDomain() {
    const url = $("domainInput").value.trim();

    if (!url) {
        showResult("domainResult", "Masukkan URL terlebih dahulu.");
        return;
    }

    try {
        new URL(url);
    } catch {
        showResult("domainResult", "Format URL tidak valid.");
        return;
    }

    setLoading("scanButton", true, "🔍 SCAN URL");
    showResult("domainResult", "Mengirim URL ke VirusTotal...");

    try {
        const response = await fetch(API_URL + "/api/virustotal/url", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "Gagal mengirim URL.");
        }

        const analysisId = data.analysis?.id;

        if (!analysisId) {
            throw new Error("ID analisis tidak ditemukan.");
        }

        showResult(
            "domainResult",
            "URL berhasil dikirim.\nMenunggu hasil analisis VirusTotal..."
        );

        let completed = false;

        for (let attempt = 0; attempt < 12; attempt++) {
            await new Promise(resolve => setTimeout(resolve, 5000));

            const resultResponse = await fetch(
                API_URL + "/api/virustotal/analysis/" +
                encodeURIComponent(analysisId)
            );

            const resultData = await resultResponse.json();

            if (!resultResponse.ok || !resultData.success) {
                throw new Error("Gagal mengambil hasil analisis.");
            }

            const attributes = resultData.analysis?.attributes;

            if (attributes?.status === "completed") {
                const stats = attributes.stats || {};

                showResult(
                    "domainResult",
                    "ANALISIS SELESAI\n\n" +
                    "URL: " + url + "\n" +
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
                "Analisis masih diproses. Silakan coba periksa kembali beberapa saat lagi."
            );
        }

    } catch (error) {
        showResult("domainResult", "ERROR: " + error.message);
    } finally {
        setLoading("scanButton", false, "🔍 SCAN URL");
    }
}

// ==============================
// SCAM DETECTION
// ==============================

$("scamButton").addEventListener("click", () => {
    const evidence = $("scamInput").value.trim();

    if (!evidence) {
        showResult("scamResult", "Masukkan teks atau bukti terlebih dahulu.");
        return;
    }

    showResult(
        "scamResult",
        "Bukti berhasil diterima.\nPemeriksaan otomatis belum terhubung. Jangan menganggap teks ini sebagai hasil deteksi scam."
    );

    scamCount++;
    investigationCount++;
    updateCounters();
});

// ==============================
// EVIDENCE STORAGE
// ==============================

function getEvidence() {
    try {
        return JSON.parse(localStorage.getItem("justlEvidence") || "[]");
    } catch {
        return [];
    }
}

function saveEvidence() {
    const title = $("evidenceTitle").value.trim();
    const content = $("evidenceContent").value.trim();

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

    localStorage.setItem("justlEvidence", JSON.stringify(reports));

    $("evidenceTitle").value = "";
    $("evidenceContent").value = "";

    renderEvidence();
    alert("Laporan berhasil disimpan.");
}

function deleteEvidence(id) {
    const reports = getEvidence().filter(report => report.id !== id);

    localStorage.setItem("justlEvidence", JSON.stringify(reports));
    renderEvidence();
}

function renderEvidence() {
    const container = $("evidenceList");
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

        item.append(title, date, content, remove);
        container.appendChild(item);
    });
}

$("saveEvidenceButton").addEventListener("click", saveEvidence);

renderEvidence();
updateCounters();
