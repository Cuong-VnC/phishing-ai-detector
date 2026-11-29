/**
 * ScamShield-AI — popup.
 * Popup KHÔNG tự gọi API: nó chỉ hiển thị kết quả mà background service worker
 * đã kiểm tra sẵn cho tab hiện tại (kiểm tra chủ động). Nút "Kiểm tra lại"
 * yêu cầu background kiểm tra lại, bỏ qua cache.
 */

const SITE_URL = SCAMSHIELD_CONFIG.SITE_URL;

const $ = (id) => document.getElementById(id);

const SOURCE_LABELS = {
    whitelist: "Danh sách tin cậy",
    ai_analysis: "Mô hình AI",
    database_blacklist: "Cơ sở dữ liệu đen",
    database_whitelist: "Cơ sở dữ liệu trắng",
    urlhaus_database: "URLhaus",
    google_safe_browsing: "Google Safe Browsing",
    domain_check: "Kiểm tra tên miền",
};

const VERDICT_TEXT = {
    safe: { pill: "AN TOÀN", desc: "Chưa thấy dấu hiệu lừa đảo. Tuy vậy, hãy luôn kiểm tra kỹ tên miền trước khi đăng nhập." },
    suspicious: { pill: "NGHI NGỜ — CẦN THẬN TRỌNG", desc: "Trang có một số dấu hiệu đáng ngờ. Không nên nhập thông tin nhạy cảm cho đến khi chắc chắn." },
    danger: { pill: "NGUY HIỂM: URL LỪA ĐẢO", desc: "Đừng nhập mật khẩu, mã OTP hay chuyển tiền trên trang này. Hãy đóng tab và báo cáo nếu cần." },
    dead: { pill: "TÊN MIỀN KHÔNG TỒN TẠI", desc: "Tên miền này không phân giải được trên Internet — có thể đã bị xóa hoặc chưa từng được đăng ký." },
};

const RISK_COLOR = {
    safe: "var(--success)",
    suspicious: "var(--warning)",
    danger: "var(--danger)",
    dead: "var(--grey)",
    unknown: "var(--grey)",
};

function showState(id) {
    ["stateChecking", "stateSkipped", "stateUnknown", "stateResult"].forEach((s) => {
        $(s).hidden = s !== id;
    });
}

function fmtAge(v) {
    if (v === null || v === undefined || v === "N/A") return null;
    const n = Number(v);
    if (Number.isFinite(n)) return n.toLocaleString("vi-VN") + " ngày";
    return String(v);
}

function reasonRows(st) {
    const rows = [];
    const tr = st.technical_report || {};
    const di = st.domain_info || {};
    if (st.source) rows.push(["Nguồn kết luận", SOURCE_LABELS[st.source] || st.source]);
    if (st.risk_level) rows.push(["Mức rủi ro", st.risk_level]);
    const age = fmtAge(tr.domain_age ?? (di.whois && di.whois.age_days));
    if (age) rows.push(["Tuổi tên miền", age]);
    if (tr.impersonation_risk) rows.push(["Nguy cơ giả mạo", tr.impersonation_risk]);
    if (tr.is_shortened === true) rows.push(["Link rút gọn", "Có"]);
    if (tr.nn_probability !== undefined && tr.nn_probability !== null) {
        rows.push(["Điểm mô hình NN", (Number(tr.nn_probability) * 100).toFixed(1) + "%"]);
    }
    if (di.tls && di.tls.checked) {
        rows.push(["Chứng chỉ TLS", di.tls.valid === true ? "Hợp lệ" : "Không hợp lệ"]);
    }
    if (di.status) {
        const map = { active: "Đang hoạt động", inactive: "Không hoạt động", nonexistent: "Không tồn tại" };
        rows.push(["Trạng thái tên miền", map[di.status] || di.status]);
    }
    if (st.warning) rows.push(["Cảnh báo", st.warning]);
    return rows;
}

function renderResult(st) {
    const pill = $("verdictPill");
    const txt = VERDICT_TEXT[st.cls] || { pill: "CHƯA RÕ", desc: "" };
    pill.textContent = txt.pill;
    pill.className = "verdict-pill " + st.cls;
    $("verdictDesc").textContent = st.message && st.cls === "dead" ? st.message : txt.desc;

    const pct = (st.probability !== null && st.probability !== undefined && Number.isFinite(Number(st.probability)))
        ? Math.max(0, Math.min(100, Number(st.probability) * 100)) : null;
    $("riskValue").textContent = pct === null ? "—" : pct.toFixed(0) + "%";
    const fill = $("riskFill");
    fill.style.width = pct === null ? "0%" : pct.toFixed(0) + "%";
    fill.style.background = RISK_COLOR[st.cls] || "var(--grey)";

    const ul = $("reasonsList");
    ul.innerHTML = "";
    reasonRows(st).forEach(([label, value]) => {
        const li = document.createElement("li");
        const k = document.createElement("span");
        k.className = "reason-key";
        k.textContent = label;
        const v = document.createElement("span");
        v.className = "reason-val";
        v.textContent = value;
        li.append(k, v);
        ul.appendChild(li);
    });

    $("checkedAt").textContent = st.time
        ? "Kiểm tra lúc " + new Date(st.time).toLocaleString("vi-VN")
        : "";
    showState("stateResult");
}

function renderState(st) {
    if (!st) { showState("stateChecking"); return; }
    if (st.state === "checking") { showState("stateChecking"); return; }
    if (st.state === "skipped") { showState("stateSkipped"); return; }
    if (st.state === "unknown") {
        if (st.error) $("unknownReason").textContent = st.error + " Đây KHÔNG phải kết luận an toàn.";
        showState("stateUnknown");
        return;
    }
    renderResult(st);
}

async function getTabState(tabId) {
    try {
        return await chrome.runtime.sendMessage({ type: "scamshield-get-tab", tabId });
    } catch (e) {
        return null;
    }
}

let currentTab = null;
let pollTimer = null;

async function refresh() {
    if (!currentTab) return;
    const res = await getTabState(currentTab.id);
    renderState(res && res.state);
    // Đang kiểm tra thì hỏi lại mỗi 2s cho tới khi có kết quả (tối đa ~95s).
    if (res && res.state && res.state.state === "checking") {
        clearTimeout(pollTimer);
        pollTimer = setTimeout(refresh, 2000);
    }
}

document.addEventListener("DOMContentLoaded", async () => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    currentTab = tab || null;
    if (currentTab && currentTab.url) {
        $("tabUrl").textContent = currentTab.url;
        $("tabUrl").title = currentTab.url;
        $("detailsLink").href = SITE_URL + "/?url=" + encodeURIComponent(currentTab.url);
    } else {
        $("tabUrl").textContent = "Không lấy được địa chỉ tab.";
        $("detailsLink").href = SITE_URL + "/";
    }
    // Nếu background chưa có trạng thái cho tab này (vd. vừa cài extension),
    // yêu cầu kiểm tra ngay thay vì đứng im.
    const res = await getTabState(currentTab ? currentTab.id : -1);
    if (!res || !res.state) {
        if (currentTab && currentTab.url) {
            try {
                await chrome.runtime.sendMessage({ type: "scamshield-check-now", tabId: currentTab.id, url: currentTab.url });
            } catch (e) { /* ignore */ }
        }
    }
    refresh();

    $("recheckBtn").addEventListener("click", async () => {
        if (!currentTab || !currentTab.url) return;
        showState("stateChecking");
        try {
            await chrome.runtime.sendMessage({ type: "scamshield-recheck", tabId: currentTab.id, url: currentTab.url });
        } catch (e) { /* ignore */ }
        refresh();
    });
});
