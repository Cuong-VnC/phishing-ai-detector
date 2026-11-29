/**
 * ScamShield-AI — background service worker (Manifest V3).
 *
 * Nhiệm vụ chính: KIỂM TRA CHỦ ĐỘNG. Mỗi khi người dùng mở một trang web,
 * extension tự gọi POST /predict để kiểm tra URL đó — không cần mở popup.
 * Kết quả được cache 24h, hiện bằng badge trên icon, và hiện banner cảnh báo
 * trên trang khi kết quả là Nguy hiểm / Nghi ngờ.
 *
 * Nguyên tắc fail-closed (giống website): lỗi mạng, timeout hay response
 * không hợp lệ thì KHÔNG BAO GIỜ hiện AN TOÀN — chỉ hiện trạng thái
 * "chưa rõ" (badge xám).
 */

importScripts("config.js");

const API_BASE = SCAMSHIELD_CONFIG.API_BASE;
const SITE_URL = SCAMSHIELD_CONFIG.SITE_URL;
const SITE_HOST = (() => {
    try { return new URL(SITE_URL).hostname.toLowerCase(); } catch (e) { return ""; }
})();

// Render free tier ngủ khi không dùng: lần gọi đầu có thể mất tới ~90s.
// Website dùng timeout 90s + thông báo "máy chủ đang khởi động lại" —
// extension dùng cùng con số này.
const CHECK_TIMEOUT_MS = 90000;
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_CACHE_ENTRIES = 500;

// Badge tối đa 4 ký tự. Màu theo đúng palette của website.
const BADGE = {
    checking:    { text: "…", color: "#78716c" },
    safe:        { text: "✓", color: "#16a34a" },
    suspicious:  { text: "!", color: "#d97706" },
    danger:      { text: "!", color: "#dc2626" },
    dead:        { text: "✕", color: "#78716c" },
    unknown:     { text: "?", color: "#78716c" },
};

const VERDICT_LABELS = {
    safe: "An toàn",
    suspicious: "Nghi ngờ",
    danger: "Nguy hiểm",
    dead: "Không tồn tại",
};

/* ---- Ánh xạ kết luận: COPY Y NGUYÊN từ frontend/script.js verdictClassOf() ----
   để extension cho cùng một kết luận với website trên cùng một URL. */
function verdictClassOf(data) {
    const status = String((data && data.status) || "");
    if (status === "DomainNotFound") return "dead";
    if (status.includes("Phishing")) return "danger";
    if (status === "Safe") {
        const p = Number(data.probability);
        if (Number.isFinite(p) && p >= 0.4) return "suspicious";
        return "safe";
    }
    return "suspicious";
}

function verdictLabelOf(data) {
    return VERDICT_LABELS[verdictClassOf(data)] || "Chưa rõ";
}

/* ---- Trang nào thì bỏ qua (không kiểm tra) ---- */
function shouldSkipUrl(raw) {
    let u;
    try { u = new URL(raw); } catch (e) { return true; }
    if (u.protocol !== "http:" && u.protocol !== "https:") return true;
    const host = u.hostname.toLowerCase();
    if (host === "localhost" || host === "127.0.0.1" || host.endsWith(".localhost")) return true;
    if (host.includes("scamshield")) return true; // website ScamShield-AI
    if (SITE_HOST && host === SITE_HOST) return true;
    if (host === "phishing-ai-api.onrender.com") return true; // API
    return false;
}

const inflight = new Map(); // "tabId|url" -> Promise (tránh check trùng)
const lastUrlByTab = new Map(); // tabId -> url đã xử lý gần nhất

function cacheKey(url) { return "cache:" + url; }
function tabKey(tabId) { return "tab:" + tabId; }

function setBadge(tabId, kind) {
    const b = BADGE[kind] || BADGE.unknown;
    chrome.action.setBadgeText({ tabId, text: b.text }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ tabId, color: b.color }).catch(() => {});
}

function clearBadge(tabId) {
    chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
}

async function getCached(url) {
    try {
        const got = await chrome.storage.local.get(cacheKey(url));
        const entry = got[cacheKey(url)];
        if (entry && Date.now() - entry.time < CACHE_TTL_MS) return entry.data;
    } catch (e) { /* storage lỗi thì coi như chưa cache */ }
    return null;
}

async function putCached(url, data) {
    try {
        await chrome.storage.local.set({ [cacheKey(url)]: { data, time: Date.now() } });
        // Chống cache phình vô hạn: quá 500 mục thì xóa 100 mục cũ nhất.
        const all = await chrome.storage.local.get(null);
        const keys = Object.keys(all).filter((k) => k.startsWith("cache:"));
        if (keys.length > MAX_CACHE_ENTRIES) {
            keys.sort((a, b) => (all[a].time || 0) - (all[b].time || 0));
            await chrome.storage.local.remove(keys.slice(0, keys.length - MAX_CACHE_ENTRIES));
        }
    } catch (e) { /* cache chỉ là tối ưu, lỗi thì bỏ qua */ }
}

async function saveTabState(tabId, state) {
    try { await chrome.storage.local.set({ [tabKey(tabId)]: state }); } catch (e) { /* ignore */ }
}

async function applyResult(tabId, url, data) {
    const cls = verdictClassOf(data);
    const prob = Number(data.probability);
    const state = {
        url,
        state: cls,
        cls,
        label: verdictLabelOf(data),
        probability: Number.isFinite(prob) ? prob : null,
        risk_level: data.risk_level || null,
        source: data.source || null,
        domain_status: data.domain_status || null,
        warning: data.warning || null,
        technical_report: data.technical_report || null,
        domain_info: data.domain_info || null,
        message: data.message || null,
        time: Date.now(),
    };
    await saveTabState(tabId, state);
    setBadge(tabId, cls);

    if (cls === "danger") {
        const pct = state.probability !== null ? Math.round(state.probability * 100) + "%" : "";
        chrome.notifications.create({
            type: "basic",
            iconUrl: "icons/icon48.png",
            title: "ScamShield-AI: Trang web nguy hiểm!",
            message: `Trang này được đánh giá NGUY HIỂM${pct ? " (rủi ro " + pct + ")" : ""}. Đừng nhập mật khẩu, mã OTP hay chuyển tiền.`,
            priority: 2,
        }).catch(() => {});
    }
    if (cls === "danger" || cls === "suspicious") {
        chrome.tabs.sendMessage(tabId, {
            type: "scamshield-show-banner",
            cls,
            label: state.label,
            probability: state.probability,
            risk_level: state.risk_level,
            url,
            siteUrl: SITE_URL,
        }).catch(() => { /* content script chưa sẵn sàng: bỏ qua, popup vẫn có kết quả */ });
    }
    return state;
}

async function applyUnknown(tabId, url, errorText) {
    const state = {
        url,
        state: "unknown",
        cls: "unknown",
        label: "Chưa rõ",
        probability: null,
        risk_level: null,
        source: null,
        domain_status: null,
        warning: null,
        technical_report: null,
        domain_info: null,
        message: null,
        error: errorText || "Không kiểm tra được",
        time: Date.now(),
    };
    await saveTabState(tabId, state);
    setBadge(tabId, "unknown");
    return state;
}

async function checkUrl(url, signal) {
    const res = await fetch(`${API_BASE}/predict`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
        signal,
    });
    let data = null;
    try { data = await res.json(); } catch (e) { /* ignore */ }
    if (!res.ok) {
        throw new Error((data && data.detail) || `Máy chủ trả về lỗi HTTP ${res.status}`);
    }
    if (!data || typeof data.status !== "string") {
        throw new Error("Dữ liệu trả về không hợp lệ.");
    }
    return data;
}

/* Kiểm tra một tab. force=true: bỏ qua cache (nút "Kiểm tra lại"). */
async function maybeCheck(tabId, url, force = false) {
    if (!url || shouldSkipUrl(url)) {
        lastUrlByTab.set(tabId, url || "");
        await saveTabState(tabId, { url: url || "", state: "skipped", cls: "skipped", time: Date.now() });
        clearBadge(tabId);
        return;
    }
    if (lastUrlByTab.get(tabId) === url && !force) {
        const inflightKey = `${tabId}|${url}`;
        if (inflight.has(inflightKey)) return; // đang check rồi
        // Đã có kết quả cho URL này trên tab này: đảm bảo badge còn đúng.
        try {
            const got = await chrome.storage.local.get(tabKey(tabId));
            const st = got[tabKey(tabId)];
            if (st && st.url === url && st.state && st.state !== "checking") {
                setBadge(tabId, st.cls || "unknown");
                return;
            }
        } catch (e) { /* ignore */ }
    }
    lastUrlByTab.set(tabId, url);

    const inflightKey = `${tabId}|${url}`;
    if (inflight.has(inflightKey)) return;
    const job = (async () => {
        if (!force) {
            const cached = await getCached(url);
            if (cached) {
                await applyResult(tabId, url, cached);
                return;
            }
        }
        await saveTabState(tabId, { url, state: "checking", cls: "checking", time: Date.now() });
        setBadge(tabId, "checking");
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), CHECK_TIMEOUT_MS);
        try {
            const data = await checkUrl(url, controller.signal);
            clearTimeout(timeoutId);
            await putCached(url, data);
            // Tab có thể đã chuyển sang URL khác trong lúc chờ: chỉ áp dụng
            // kết quả nếu tab vẫn đang ở đúng URL đó.
            if (lastUrlByTab.get(tabId) === url) {
                await applyResult(tabId, url, data);
            }
        } catch (err) {
            clearTimeout(timeoutId);
            if (lastUrlByTab.get(tabId) === url) {
                const msg = err && err.name === "AbortError"
                    ? "Quá 90 giây chưa có kết quả (máy chủ miễn phí có thể đang khởi động lại)."
                    : (err && err.message) || "Không kết nối được máy chủ.";
                await applyUnknown(tabId, url, msg);
            }
        } finally {
            inflight.delete(inflightKey);
        }
    })();
    inflight.set(inflightKey, job);
    return job;
}

/* ---- Theo dõi điều hướng ---- */
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === "complete" && tab.url) {
        maybeCheck(tabId, tab.url);
    }
});

chrome.webNavigation.onCommitted.addListener((details) => {
    if (details.frameId === 0 && details.url) {
        maybeCheck(details.tabId, details.url);
    }
});

chrome.tabs.onRemoved.addListener((tabId) => {
    lastUrlByTab.delete(tabId);
    chrome.storage.local.remove(tabKey(tabId)).catch(() => {});
});

chrome.tabs.onActivated.addListener(async (activeInfo) => {
    try {
        const tab = await chrome.tabs.get(activeInfo.tabId);
        const got = await chrome.storage.local.get(tabKey(activeInfo.tabId));
        const st = got[tabKey(activeInfo.tabId)];
        if (tab.url && st && st.url === tab.url && st.cls) {
            setBadge(activeInfo.tabId, st.cls);
        } else if (tab.url) {
            maybeCheck(activeInfo.tabId, tab.url);
        }
    } catch (e) { /* ignore */ }
});

/* ---- Trao đổi với popup ---- */
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || typeof msg.type !== "string") return;
    if (msg.type === "scamshield-get-tab") {
        chrome.storage.local.get(tabKey(msg.tabId)).then((got) => {
            sendResponse({ state: got[tabKey(msg.tabId)] || null });
        }).catch(() => sendResponse({ state: null }));
        return true; // trả lời bất đồng bộ
    }
    if (msg.type === "scamshield-recheck" && msg.tabId && msg.url) {
        maybeCheck(msg.tabId, msg.url, true).then(() => sendResponse({ ok: true }));
        return true;
    }
    if (msg.type === "scamshield-check-now" && msg.tabId && msg.url) {
        maybeCheck(msg.tabId, msg.url, false).then(() => sendResponse({ ok: true }));
        return true;
    }
});

/* ---- Khi cài đặt / khởi động lại: kiểm tra các tab đang mở ---- */
async function checkOpenTabs() {
    try {
        const tabs = await chrome.tabs.query({});
        for (const tab of tabs) {
            if (tab.id !== undefined && tab.url) maybeCheck(tab.id, tab.url);
        }
    } catch (e) { /* ignore */ }
}

chrome.runtime.onInstalled.addListener(() => { checkOpenTabs(); });
chrome.runtime.onStartup.addListener(() => { checkOpenTabs(); });
