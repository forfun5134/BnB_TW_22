/**
 * 跨模組共用的字元／位元組上限（本地政策，不是官方規則）。
 * 集中於此，避免同一概念在 handler、store、admin 中各寫一份而逐漸不一致。
 */

/** 帳號 ID／使用者名稱（註冊、登入、管理 API 共用）。 */
export const MAX_ACCOUNT_NAME_CHARS = 32;

/** 密碼（註冊、登入、變更、找回共用）。 */
export const MAX_PASSWORD_CHARS = 64;

/** C2S 11 的 GI token 字串上限；token 發行者未證實，驗證 fail-closed。 */
export const MAX_GI_TOKEN_CHARS = 64;

/** 管理台優惠碼長度上限。 */
export const MAX_COUPON_CODE_CHARS = 64;

/** 獎池獎品標籤長度上限。 */
export const MAX_REWARD_LABEL_CHARS = 64;

/** 頻道名稱長度上限（設定檔 `BNB_CHANNELS`）。 */
export const MAX_CHANNEL_NAME_CHARS = 64;

/** 頻道設定筆數上限（設定檔 `BNB_CHANNELS`）。 */
export const MAX_CHANNEL_ENTRIES = 64;

/** 登入封包第 7 欄（完整性探測字串）單一字串的位元組上限，超過即判定欄位無效。 */
export const MAX_INTEGRITY_PROBE_STR_BYTES = 64;

/**
 * 每個 session 的本地角色數（雙開：1 或 2）。登入封包 `cnt` 與 C2S 73 `SET_LOCAL_CHAR_TYPE` 的數量共用此上限。
 * 客戶端 `sub_4BABFF` 送出的數量即本地角色數；超過即整包拒絕，不做截斷。
 */
export const MAX_LOCAL_CHARS_PER_SESSION = 2;
