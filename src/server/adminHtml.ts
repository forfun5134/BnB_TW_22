import { MAX_ACCOUNT_RESTRICTION_MINUTES } from "../db/store.ts";

export const ADMIN_HTML = `<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>BnB TW v22 Admin Console</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --muted:#94a3b8; --text:#f8fafc; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; --border:#334155; }
  * { box-sizing: border-box; font-family: system-ui,-apple-system,"Segoe UI","Microsoft JhengHei",sans-serif; }
  body { margin:0; background:var(--bg); color:var(--text); padding:20px; }
  header { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; margin-bottom:20px; }
  h1 { margin:0; font-size:22px; display:flex; align-items:center; gap:10px; }
  .badge { font-size:12px; background:#0284c7; color:#fff; padding:3px 9px; border-radius:999px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(165px,1fr)); gap:12px; margin-bottom:20px; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }
  .kpi .lbl { font-size:12px; color:var(--muted); }
  .kpi .val { font-size:22px; font-weight:700; margin-top:4px; color:var(--accent); }
  .cols { display:grid; grid-template-columns:repeat(auto-fit,minmax(380px,1fr)); gap:16px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:16px; overflow-x:auto; }
  .card h2 { margin:0 0 12px; font-size:16px; border-bottom:1px solid var(--border); padding-bottom:8px; display:flex; justify-content:space-between; align-items:center; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:7px 8px; border-bottom:1px solid var(--border); white-space:nowrap; }
  th { color:var(--muted); font-weight:600; }
  .row { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:10px; }
  input, select, button { background:#0f172a; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:7px 10px; font-size:13px; }
  input { flex:1; min-width:95px; }
  textarea { width:100%; min-height:180px; resize:vertical; background:#0f172a; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:9px; font:12px ui-monospace,monospace; }
  .hint { color:var(--muted); font-size:12px; line-height:1.5; margin:8px 0; }
  button { cursor:pointer; background:#0284c7; border-color:#0284c7; font-weight:600; }
  button.sm { padding:4px 8px; font-size:12px; }
  button.warn { background:#b45309; border-color:#d97706; }
  button.danger { background:var(--err); border-color:var(--err); }
  button.secondary { background:#334155; border-color:#475569; }
  .status { font-size:12px; color:var(--ok); min-height:18px; }
  .err { color:var(--err); }
  .pill { font-size:11px; padding:2px 6px; border-radius:4px; background:#334155; }
  .pill.warn { background:#78350f; color:#fde68a; }
</style>
</head>
<body>
<header>
  <h1>爆爆王 BnB TW v22 管理台 <span class="badge">LIVE</span></h1>
  <div class="row" style="margin:0">
    <input id="token" placeholder="Admin Token (公開綁定位址必填)" style="max-width:240px" />
    <button class="secondary" onclick="probeAll()">探測全體 Ping+遙測</button>
    <button class="secondary" onclick="loadStats()">立即重新整理</button>
  </div>
</header>

<div class="grid" id="kpis"></div>

<div class="card">
  <h2>全頻公告與 GM 指令</h2>
  <div class="row">
    <input id="bcMsg" placeholder="輸入全頻道公告訊息..." />
    <select id="bcStyle">
      <option value="system">系統黃字 (S2C 49)</option>
      <option value="speaker">大聲公 (S2C 21)</option>
      <option value="banner">頻道橫幅 (S2C 26)</option>
      <option value="admin122">官方廣播 (S2C 122)</option>
      <option value="slot120">聊天區通知 (S2C 120)</option>
    </select>
    <button onclick="sendBroadcast()">發送全服公告</button>
  </div>
  <div class="row">
    <input id="evTitle" placeholder="活動彈窗標題 (S2C 29)" />
    <input id="evBody" placeholder="活動內容說明..." />
    <input id="evItems" placeholder="預覽道具ID (逗號分隔, 選填)" />
    <button onclick="sendEventNotice()">推播活動彈窗</button>
  </div>
  <div class="row">
    <input id="gCharId" placeholder="角色 ID (例: player1)" />
    <input id="gLucci" type="number" placeholder="+Lucci" />
    <input id="gCash" type="number" placeholder="+Cash" />
    <input id="gItemId" type="number" min="0" max="4294967295" placeholder="發送道具ID (選填)" />
    <button onclick="sendGrant()">發放獎勵</button>
  </div>
  <div class="row">
    <input id="rkCharId" placeholder="角色 ID (階級設定)" />
    <input id="rkFlag" type="number" min="0" max="10" placeholder="Rank (0..10)" />
    <input id="rkLevel" type="number" min="1" max="255" placeholder="等級 (選填)" />
    <button onclick="sendRank()">更新階級 (S2C 241)</button>
    <input id="hbTarget" placeholder="角色 ID / 帳號 (外掛處置)" />
    <input id="hbMins" type="number" min="0" max="${MAX_ACCOUNT_RESTRICTION_MINUTES}" placeholder="封鎖分鐘 (0=僅踢除，最多 ${MAX_ACCOUNT_RESTRICTION_MINUTES})" />
    <button class="danger" onclick="sendHackban()">外掛偵測踢除 (S2C 191)</button>
  </div>
  <div class="row">
    <input id="mUser" placeholder="禁言帳號 Username" />
    <input id="mMins" type="number" min="0" max="${MAX_ACCOUNT_RESTRICTION_MINUTES}" placeholder="禁言分鐘數 (0=解禁，最多 ${MAX_ACCOUNT_RESTRICTION_MINUTES})" />
    <button class="warn" onclick="sendMute()">禁言 / 解禁</button>
    <input id="bUser" placeholder="封鎖帳號 Username" />
    <input id="bMins" type="number" min="0" max="${MAX_ACCOUNT_RESTRICTION_MINUTES}" placeholder="封鎖分鐘數 (0=解鎖，最多 ${MAX_ACCOUNT_RESTRICTION_MINUTES})" />
    <button class="danger" onclick="sendBan()">封鎖 / 解鎖帳號</button>
  </div>
  <div class="row">
    <input id="delUser" placeholder="永久刪除帳號 Username" />
    <input id="delConfirm" placeholder="再次輸入相同帳號名稱以確認" />
    <button class="danger" onclick="deleteAccount()">永久刪除帳號與角色（不可逆）</button>
  </div>
  <div class="row">
    <input id="spTarget" placeholder="網咖加成對象 (空白=全體)" />
    <input id="spSlot" type="number" min="0" max="7" value="0" placeholder="Slot (0..7)" />
    <input id="spPct" type="number" min="0" max="255" value="150" placeholder="加成 %" />
    <input id="spMsg" placeholder="加成提示訊息 (選填)" />
    <button onclick="sendSlotPercent()">推播加成 (S2C 264)</button>
  </div>
  <div class="row">
    <input id="niTarget" placeholder="名單彈窗對象 (空白=全體)" />
    <input id="niTitle" placeholder="名單彈窗標題 (S2C 267)" />
    <input id="niIds" placeholder="角色名單 (逗號分隔)" />
    <button onclick="sendNoticeIds()">發送名單 (S2C 267)</button>
  </div>
  <div class="row">
    <span class="pill">REST JSON 檢視</span>
    <button class="sm secondary" onclick="inspectApi('/api/players')">/api/players</button>
    <button class="sm secondary" onclick="inspectApi('/api/sessions')">/api/sessions</button>
    <button class="sm secondary" onclick="inspectApi('/api/rooms')">/api/rooms</button>
    <button class="sm secondary" onclick="inspectApi('/api/reports')">/api/reports</button>
    <button class="sm secondary" onclick="inspectApi('/api/udp')">/api/udp</button>
    <button class="sm secondary" onclick="inspectApi('/api/audit')">/api/audit</button>
  </div>
  <pre id="apiDump" style="display:none;max-height:180px;overflow:auto;background:#0f172a;border:1px solid var(--border);border-radius:6px;padding:8px;font-size:12px;margin:0 0 8px"></pre>
  <div id="status" class="status"></div>
</div>

<div class="cols">
  <div class="card">
    <h2>線上玩家 (<span id="pCount">0</span>)</h2>
    <table><thead><tr><th>角色</th><th>等級</th><th>Lucci</th><th>房間</th><th>RTT</th><th>操作</th></tr></thead><tbody id="playersTbl"></tbody></table>
  </div>
  <div class="card">
    <h2>對戰房間 (<span id="rCount">0</span>)</h2>
    <table><thead><tr><th>房號</th><th>房名</th><th>模式</th><th>人數</th><th>地圖</th><th>狀態</th></tr></thead><tbody id="roomsTbl"></tbody></table>
  </div>
</div>

<div class="card">
  <h2>即時連線 Sessions (<span id="sessCount">0</span>)</h2>
  <table>
    <thead><tr><th>ID</th><th>角色 / 帳號</th><th>Role / Stage</th><th>RTT</th><th>遙測 332 / 333</th><th>狀態標籤</th><th>探測</th></tr></thead>
    <tbody id="sessionsTbl"></tbody>
  </table>
</div>

<div class="cols">
  <div class="card">
    <h2>玩家檢舉紀錄 C2S 105 (<span id="repCount">0</span>)</h2>
    <table><thead><tr><th>時間</th><th>檢舉人</th><th>被檢舉</th><th>類型</th><th>原因</th></tr></thead><tbody id="reportsTbl"></tbody></table>
  </div>
  <div class="card">
    <h2>客戶端異常與完整性警示 (<span id="warnCount">0</span>)</h2>
    <table><thead><tr><th>時間</th><th>帳號 / 角色</th><th>等級</th><th>訊息</th></tr></thead><tbody id="warnsTbl"></tbody></table>
  </div>
</div>

<div class="cols">
  <div class="card">
    <h2>商城目錄 (fxstock.ini 動態熱更新)</h2>
    <div class="row">
      <input id="sId" type="number" min="1" max="4294967295" placeholder="ItemID" />
      <input id="sName" placeholder="名稱" />
      <input id="sLucci" type="number" min="0" max="4294967295" placeholder="Lucci價" />
      <input id="sCash" type="number" min="0" max="4294967295" placeholder="Cash價" />
      <button onclick="upsertShop()">新增/更新</button>
    </div>
    <table><thead><tr><th>ID</th><th>品名</th><th>Lucci</th><th>Cash</th><th>天數</th></tr></thead><tbody id="shopTbl"></tbody></table>
  </div>
  <div class="card">
    <h2>序號活動 (Coupon)</h2>
    <div class="row">
      <input id="cCode" placeholder="序號 (例: SUMMER26)" />
      <input id="cItem" type="number" min="0" max="4294967295" placeholder="道具ID" />
      <input id="cLucci" type="number" placeholder="Lucci" />
      <input id="cCash" type="number" min="0" max="4294967295" placeholder="Cash" />
      <input id="cMax" type="number" min="1" max="4294967295" placeholder="次數上限" value="100" />
      <input id="cDays" type="number" min="1" max="3650" placeholder="有效天數 (1..3650)" value="90" />
      <button onclick="createCoupon()">建立序號</button>
    </div>
    <table><thead><tr><th>序號</th><th>道具</th><th>Lucci</th><th>Cash</th><th>已兌換</th></tr></thead><tbody id="couponsTbl"></tbody></table>
  </div>
</div>

<div class="cols">
  <div class="card">
    <h2>轉蛋 / 魔力籃獎池</h2>
    <p class="hint">管理 Gachapon 與 Magic Basket 的掉落內容。伺服器不假定官方道具 ID；請依營運設定提供 1–100 筆有效目錄道具。</p>
    <div class="row">
      <select id="rewardPoolName"><option value="gachapon">Gachapon</option><option value="basket">Magic Basket</option></select>
      <button class="secondary" onclick="loadRewardPool()">讀取獎池</button>
      <button onclick="saveRewardPool()">儲存獎池</button>
    </div>
    <textarea id="rewardPoolItems" spellcheck="false" aria-label="獎池 JSON" placeholder='[{"slot":0,"item_id":2001,"qty":1,"weight":10,"label":"item label","rare":false}]'></textarea>
    <p class="hint">JSON 欄位：slot、item_id、qty、weight、label。儲存前會由伺服器驗證道具目錄、數量、權重與唯一 slot。</p>
  </div>
  <div class="card">
    <h2>道具兌換券規則</h2>
    <p class="hint">只有明確設定的券道具可由 C2S 286 兌換；此處設定不代表任何 item ID 是官方券。</p>
    <div class="row">
      <input id="couponItemId" type="number" min="1" max="4294967295" placeholder="券道具 ID" />
      <input id="couponRewardItemId" type="number" min="1" max="4294967295" placeholder="獎勵道具 ID" />
      <input id="couponRewardQty" type="number" min="1" max="999" value="1" placeholder="數量" />
      <input id="couponPeriodDays" type="number" min="0" max="3650" value="30" placeholder="天數" />
      <button onclick="saveItemCouponRule()">設定 / 更新</button>
      <button class="danger" onclick="removeItemCouponRuleFromForm()">移除規則</button>
      <button class="secondary" onclick="loadItemCouponRules()">重新載入</button>
    </div>
    <table><thead><tr><th>券道具</th><th>獎勵道具</th><th>數量</th><th>天數</th><th></th></tr></thead><tbody id="itemCouponsTbl"></tbody></table>
  </div>
</div>

<div class="cols">
  <div class="card">
    <h2>公會系統 (<span id="gCount">0</span>)</h2>
    <div class="row">
      <input id="gdName" placeholder="公會名稱" />
      <input id="gdChar" placeholder="加入角色ID (選填)" />
      <input id="gdNotice" placeholder="公會公告 (選填)" />
      <button onclick="saveGuild()">建立 / 指派</button>
    </div>
    <div class="row">
      <input id="frOwner" placeholder="角色ID" />
      <input id="frTarget" placeholder="好友角色ID" />
      <button onclick="saveFriend('add')">加好友</button>
      <button class="secondary" onclick="saveFriend('remove')">刪好友</button>
    </div>
    <table><thead><tr><th>ID</th><th>公會名稱</th><th>圖示版本</th></tr></thead><tbody id="guildsTbl"></tbody></table>
  </div>
  <div class="card">
    <h2>帳號總覽 (<span id="aCount">0</span>)</h2>
    <table><thead><tr><th>帳號</th><th>Cash</th><th>狀態</th></tr></thead><tbody id="accTbl"></tbody></table>
  </div>
</div>

<div class="card">
  <h2>近期對戰紀錄</h2>
  <table><thead><tr><th>ID</th><th>地圖</th><th>勝方隊伍</th><th>耗時(ms)</th><th>參賽玩家</th></tr></thead><tbody id="matchTbl"></tbody></table>
</div>

<script>
// Escape every API-derived value interpolated into innerHTML; prefer textContent for new UI fields.
const esc = s => String(s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
const fmtTime = ms => ms ? new Date(ms).toLocaleTimeString() : '-';
const MODE_NAMES = {0:'普通',1:'賽車',2:'Bula圈地',3:'活動',4:'抓兔子',10:'生存',11:'刺蝟',12:'隊長',13:'限時炸彈',14:'怪物',15:'練習'};
function hdrs() {
  const t = document.getElementById('token').value.trim();
  const h = {'Content-Type':'application/json'};
  if (t) h['Authorization'] = 'Bearer ' + t;
  return h;
}
function setMsg(msg, isErr=false) {
  const el = document.getElementById('status');
  el.className = isErr ? 'status err' : 'status';
  el.textContent = msg;
}
async function postJson(url, body) {
  const r = await fetch(url, { method:'POST', headers:hdrs(), body:JSON.stringify(body) });
  const j = await r.json().catch(()=>({error:r.statusText}));
  if (!r.ok) { setMsg(j.error || '請求失敗', true); return null; }
  setMsg(j.message || '操作完成');
  await loadStats();
  return j;
}
async function sendBroadcast() { await postJson('/api/broadcast', { message: bcMsg.value, style: bcStyle.value }); bcMsg.value=''; }
async function sendEventNotice() {
  const itemIds = evItems.value.split(',').map(x => Number(x.trim())).filter(n => Number.isFinite(n) && n > 0);
  await postJson('/api/event_notice', { title: evTitle.value.trim(), body: evBody.value.trim(), itemIds });
}
async function sendGrant() {
  await postJson('/api/grant', {
    charId: gCharId.value.trim(),
    deltaLucci: Number(gLucci.value || 0),
    deltaCash: Number(gCash.value || 0),
    itemId: Number(gItemId.value || 0) || undefined,
  });
}
async function sendRank() {
  if (rkFlag.value.trim() === '') { setMsg('請輸入階級旗標 0..10；0 為明確重設', true); return; }
  const payload = { charId: rkCharId.value.trim(), rankFlag: Number(rkFlag.value) };
  if (rkLevel.value.trim() !== '') payload.level = Number(rkLevel.value);
  await postJson('/api/rank', payload);
}
async function sendHackban() {
  if (hbMins.value.trim() === '') { setMsg('請輸入外掛處置分鐘數；0=僅踢除', true); return; }
  await postJson('/api/hackban', { target: hbTarget.value.trim(), minutes: Number(hbMins.value) });
}
async function sendSlotPercent() {
  if (spSlot.value.trim() === '') { setMsg('請輸入加成欄位；0 為明確選擇第一欄', true); return; }
  if (spPct.value.trim() === '') { setMsg('請輸入加成百分比；0 為明確設為零', true); return; }
  await postJson('/api/slot_percent', {
    target: spTarget.value.trim(),
    slot: Number(spSlot.value),
    percent: Number(spPct.value),
    message: spMsg.value.trim(),
  });
}
async function sendNoticeIds() {
  const ids = niIds.value.split(',').map(x => x.trim()).filter(Boolean);
  await postJson('/api/notice_ids', {
    target: niTarget.value.trim(),
    title: niTitle.value.trim() || '名單公告',
    ids,
  });
}
async function inspectApi(path) {
  const r = await fetch(path, { headers: hdrs() });
  const j = await r.json().catch(()=>({error:r.statusText}));
  const el = document.getElementById('apiDump');
  el.style.display = 'block';
  el.textContent = JSON.stringify(j, null, 2);
  if (!r.ok) { setMsg(j.error || '讀取失敗', true); return; }
  setMsg('已載入 ' + path);
}
async function sendMute() {
  if (mMins.value.trim() === '') { setMsg('請輸入禁言分鐘數；0=解除', true); return; }
  await postJson('/api/mute', { username: mUser.value.trim(), minutes: Number(mMins.value) });
}
async function quickMute(username, minutes) { await postJson('/api/mute', { username, minutes }); }
async function sendBan() {
  if (bMins.value.trim() === '') { setMsg('請輸入封鎖分鐘數；0=解除', true); return; }
  await postJson('/api/ban', { username: bUser.value.trim(), minutes: Number(bMins.value) });
}
async function deleteAccount() {
  if (delUser.value.trim() === '') { setMsg('請輸入要刪除的帳號', true); return; }
  if (delConfirm.value !== delUser.value.trim()) { setMsg('確認欄位必須與帳號名稱完全相同', true); return; }
  if (!confirm('確定永久刪除帳號 ' + delUser.value.trim() + ' 及其所有角色？此操作不可逆。')) return;
  const result = await postJson('/api/account/delete', { username: delUser.value.trim(), confirm: delConfirm.value });
  if (result) { delUser.value = ''; delConfirm.value = ''; }
}
async function kick(target) { await postJson('/api/kick', { target }); }
async function pingSession(target, challenge='ping') { await postJson('/api/ping', { target, challenge }); }
async function probeAll() { await postJson('/api/ping', { challenge:'all' }); }
async function upsertShop() {
  if (sId.value.trim() === '') { setMsg('請輸入商品 ID', true); return; }
  if (sName.value.trim() === '') { setMsg('請輸入商品名稱', true); return; }
  if (sLucci.value.trim() === '' || sCash.value.trim() === '') {
    setMsg('請明確輸入 Lucci 與 Cash 價格；0 為明確免費', true);
    return;
  }
  await postJson('/api/shop', {
    item_id: Number(sId.value), name: sName.value.trim(), slot_type: 2, part_slot: 1,
    price_lucci: Number(sLucci.value || 0), price_cash: Number(sCash.value || 0), period_days: 30, qty: 1,
  });
}
async function createCoupon() {
  if (cDays.value.trim() === '') { setMsg('請輸入序號有效天數 (1..3650)', true); return; }
  await postJson('/api/coupons', {
    code: cCode.value.trim(), reward_item_id: Number(cItem.value || 0),
    reward_lucci: Number(cLucci.value || 0), reward_cash: Number(cCash.value || 0),
    max_uses: Number(cMax.value || 100), days: Number(cDays.value),
  });
}
async function loadRewardPool() {
  const r = await fetch('/api/reward-pools', { headers:hdrs() });
  const j = await r.json().catch(()=>({error:r.statusText}));
  if (!r.ok) { setMsg(j.error || '讀取獎池失敗', true); return; }
  const items = j[rewardPoolName.value];
  if (!Array.isArray(items)) { setMsg('伺服器回傳的獎池格式錯誤', true); return; }
  rewardPoolItems.value = JSON.stringify(items.map(it => ({
    slot: it.slot, item_id: it.item_id, qty: it.qty, weight: it.weight, label: it.label || '', rare: it.rare === 1,
  })), null, 2);
  setMsg('已載入 ' + rewardPoolName.value + ' 獎池');
}
async function saveRewardPool() {
  let items;
  try { items = JSON.parse(rewardPoolItems.value); }
  catch { setMsg('獎池內容不是有效 JSON', true); return; }
  if (!Array.isArray(items)) { setMsg('獎池必須是 JSON 陣列', true); return; }
  const result = await postJson('/api/reward-pools', { pool:rewardPoolName.value, items });
  if (result) await loadRewardPool();
}
async function loadItemCouponRules() {
  const r = await fetch('/api/item-coupons', { headers:hdrs() });
  const j = await r.json().catch(()=>({error:r.statusText}));
  if (!r.ok) { setMsg(j.error || '讀取道具券規則失敗', true); return; }
  itemCouponsTbl.innerHTML = (j.itemCouponRules || []).map(rule =>
    '<tr><td>'+esc(rule.coupon_item_id)+'</td><td>'+esc(rule.reward_item_id)+'</td><td>'+esc(rule.reward_qty)+'</td><td>'+esc(rule.period_days)+'</td>' +
    '<td><button class="sm danger" data-id="'+esc(rule.coupon_item_id)+'" onclick="removeItemCouponRule(Number(this.dataset.id))">移除</button></td></tr>'
  ).join('');
  setMsg('已載入 '+(j.itemCouponRules || []).length+' 條道具券規則');
}
async function saveItemCouponRule() {
  if (couponPeriodDays.value.trim() === '') {
    setMsg('請輸入道具券獎勵期限；0 為明確設定永久', true);
    return;
  }
  const result = await postJson('/api/item-coupons', {
    action:'set', coupon_item_id:Number(couponItemId.value), reward_item_id:Number(couponRewardItemId.value),
    reward_qty:Number(couponRewardQty.value || 1), period_days:Number(couponPeriodDays.value || 0),
  });
  if (result) await loadItemCouponRules();
}
async function removeItemCouponRule(itemId) {
  const result = await postJson('/api/item-coupons', { action:'remove', coupon_item_id:Number(itemId) });
  if (result) await loadItemCouponRules();
}
async function removeItemCouponRuleFromForm() {
  if (!couponItemId.value) { setMsg('請先輸入要移除的券道具 ID', true); return; }
  await removeItemCouponRule(couponItemId.value);
}
async function saveGuild() {
  const notice = gdNotice.value.trim();
  await postJson('/api/guilds', { name: gdName.value.trim(), charId: gdChar.value.trim(), ...(notice ? { notice } : {}) });
}
async function saveFriend(action) {
  await postJson('/api/friends', { charId: frOwner.value.trim(), targetCharId: frTarget.value.trim(), action });
}
async function loadStats() {
  const r = await fetch('/api/stats', { headers: hdrs() });
  if (!r.ok) {
    if (r.status === 401) setMsg('請輸入正確的 Admin Token', true);
    return;
  }
  const d = await r.json();
  const sessList = d.sessions || [];
  const repList = d.playerReports || [];
  const warnList = d.integrityWarnings || [];
  const accUserByChar = {};
  for (const s of sessList) { if (s.charId && s.accountUsername) accUserByChar[s.charId] = s.accountUsername; }
  kpis.innerHTML = [
    ['線上玩家', d.onlineCount],
    ['活躍 Sessions', sessList.length],
    ['房間數量', d.roomCount],
    ['註冊帳號', d.accounts.length],
    ['檢舉 / 警示', repList.length + ' / ' + warnList.length],
    ['TCP / UDP Ports', d.ports.loginPort + '·' + d.ports.gamePort + ' / ' + d.ports.udpProbePort + '·' + d.ports.udpRelayPort],
  ].map(([l,v]) => '<div class="kpi"><div class="lbl">'+esc(l)+'</div><div class="val">'+esc(v)+'</div></div>').join('');

  pCount.textContent = d.onlinePlayers.length;
  playersTbl.innerHTML = d.onlinePlayers.map(p => {
    const uname = accUserByChar[p.charId] || p.charId;
    return '<tr><td>'+esc(p.nick)+' ('+esc(p.charId)+')</td><td>Lv.'+esc(p.level)+'</td><td>'+esc(p.lucci)+'</td><td>'+esc(p.roomSn??'大廳')+'</td><td>'+(p.lastPingRttMs!==null?esc(p.lastPingRttMs)+'ms':'-')+'</td><td>' +
      '<button class="sm warn" data-user="'+esc(uname)+'" onclick="quickMute(this.dataset.user,10)">禁言10m</button> ' +
      '<button class="sm secondary" data-user="'+esc(uname)+'" onclick="quickMute(this.dataset.user,0)">解禁</button> ' +
      '<button class="sm danger" data-char="'+esc(p.charId)+'" onclick="kick(this.dataset.char)">踢除</button></td></tr>';
  }).join('');

  rCount.textContent = d.rooms.length;
  roomsTbl.innerHTML = d.rooms.map(rm =>
    '<tr><td>#'+esc(rm.roomSn)+'</td><td>'+esc(rm.title)+'</td><td>'+esc(MODE_NAMES[rm.mode] ?? ('mode='+rm.mode))+'</td><td>'+esc(rm.curPlayers)+'/'+esc(rm.maxPlayers)+'</td><td>'+esc(rm.mapId)+'</td><td>'+(rm.stateFlag?'對戰中':'等待中')+'</td></tr>'
  ).join('');

  sessCount.textContent = sessList.length;
  sessionsTbl.innerHTML = sessList.map(s => {
    const p2pCnt = Array.isArray(s.p2pDirectPeers) ? s.p2pDirectPeers.length : 0;
    const timingStr = Array.isArray(s.lastGameTiming) ? s.lastGameTiming[0] : null;
    const tags = [
      s.slotHoldBusy ? '<span class="pill warn">SlotHold</span>' : '',
      !s.whisperEnabled ? '<span class="pill">密語關</span>' : '',
      p2pCnt > 0 ? '<span class="pill">P2P:'+esc(p2pCnt)+'</span>' : '',
      timingStr !== null ? '<span class="pill">Sync:'+esc(timingStr)+'</span>' : '',
      s.lastDesyncReport ? '<span class="pill warn">Desync#'+esc(s.lastDesyncReport.code)+'</span>' : '',
      s.crashDumpBytes > 0 ? '<span class="pill warn">Dump:'+esc(s.crashDumpBytes)+'B</span>' : '',
    ].filter(Boolean).join(' ') || '<span class="pill">正常</span>';
    const tgt = String(s.charId || s.sessionId);
    return '<tr><td>#'+esc(s.sessionId)+'</td><td>'+esc(s.charId||'-')+' / '+esc(s.accountUsername||'-')+'</td><td>'+esc(s.role)+' (S'+esc(s.stage)+')</td>' +
      '<td>'+(s.lastPingRttMs!==null?esc(s.lastPingRttMs)+' ms':'-')+'</td>' +
      '<td>'+esc(s.lastTelemetry332??'-')+' / '+esc(s.lastTelemetry333??'-')+'</td><td>'+tags+'</td>' +
      '<td><button class="sm" data-tgt="'+esc(tgt)+'" data-challenge="ping" onclick="pingSession(this.dataset.tgt,this.dataset.challenge)">Ping</button> ' +
      '<button class="sm secondary" data-tgt="'+esc(tgt)+'" data-challenge="all" onclick="pingSession(this.dataset.tgt,this.dataset.challenge)">Ping + telemetry (265 + 281-284)</button></td></tr>';
  }).join('');

  repCount.textContent = repList.length;
  reportsTbl.innerHTML = repList.map(rp =>
    '<tr><td>'+esc(fmtTime(rp.created_at))+'</td><td>#'+esc(rp.reporter_char_sn)+'</td><td>'+esc(rp.target_id)+'</td><td>action='+esc(rp.action_code)+(rp.period_days ? ' ('+esc(rp.period_days)+'d)' : '')+'</td><td>'+esc(rp.reason)+'</td></tr>'
  ).join('');

  warnCount.textContent = warnList.length;
  warnsTbl.innerHTML = warnList.map(w =>
    '<tr><td>'+esc(fmtTime(w.atMs))+'</td><td>'+esc((w.username||'-')+' / '+(w.charId||'-'))+'</td><td>'+esc(w.severity)+'</td><td>'+esc(w.message)+'</td></tr>'
  ).join('');

  shopTbl.innerHTML = d.shopItems.map(it =>
    '<tr><td>'+esc(it.item_id)+'</td><td>'+esc(it.name)+'</td><td>'+esc(it.price_lucci)+'</td><td>'+esc(it.price_cash)+'</td><td>'+esc(it.period_days)+'</td></tr>'
  ).join('');
  couponsTbl.innerHTML = d.coupons.map(c =>
    '<tr><td>'+esc(c.code)+'</td><td>'+esc(c.reward_item_id||'-')+'</td><td>'+esc(c.reward_lucci)+'</td><td>'+esc(c.reward_cash)+'</td><td>'+esc(c.uses)+'/'+esc(c.max_uses)+'</td></tr>'
  ).join('');
  gCount.textContent = (d.guilds||[]).length;
  guildsTbl.innerHTML = (d.guilds||[]).map(g =>
    '<tr><td>#'+esc(g.id)+'</td><td>'+esc(g.name)+'</td><td>v'+esc(g.icon_ver)+'</td></tr>'
  ).join('');
  aCount.textContent = d.accounts.length;
  accTbl.innerHTML = d.accounts.map(a =>
    '<tr><td>'+esc(a.username)+'</td><td>'+esc(a.cash)+'</td><td>'+(a.banned_until>Date.now()?'封鎖中':(a.muted_until>Date.now()?'禁言中':'正常'))+'</td></tr>'
  ).join('');
  matchTbl.innerHTML = d.recentMatches.map(m =>
    '<tr><td>#'+esc(m.id)+'</td><td>'+esc(m.map_id)+'</td><td>'+(m.win_team===254||m.win_team===255?'平手':'Team '+esc(m.win_team))+'</td><td>'+esc(m.duration_ms)+'</td><td>'+esc(m.players_json)+'</td></tr>'
  ).join('');
}
loadStats();
setInterval(loadStats, 3000);
</script>
</body>
</html>`;
