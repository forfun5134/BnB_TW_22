# OPCODE_COVERAGE — C2S / S2C 覆蓋核對

> 表格部分由 `server/scripts/assets/opcode_coverage.ts --rows` 產生；說明段落為人工整理。重新執行腳本即可更新表格。
> 來源：`server/src/protocol/opcodes.ts`（C2S_OP 181、S2C_OP 229）。

## 欄位口徑

- **direct ref outside builder layer**（僅 S2C）：`S2C_OP.NAME` 出現在 `server/src/server/packets/`、`server/src/protocol/` 以外的檔案（即 handler、app、admin、session、rooms 等直接發送）。
- **referenced**：`C2S_OP.NAME` / `S2C_OP.NAME` 出現在 `server/src/` 任一處（不含 `opcodes.ts`）。
- **documented**：編號出現在 `server/docs/PROTOCOL_SPEC.md`（C2S 另含 `server/docs/NATIVE_C2S_LAYOUTS.md`）表格首欄。
- **unsent-builder disposition**：`server/tests/unsent-builders.test.ts` 登記的「無生產呼叫」之 `buildS2C<N>` 構造器及其分類。

**本文件不證明布局正確。** 覆蓋只代表「有源碼與文件列」。逐欄是否與 CA.exe 一致，見 `PROTOCOL_SPEC.md` 與 `OPEN_ITEMS.md` 的「已證實／未證實」標註。

## 摘要

| 方向 | opcode | referenced | documented（首欄） | 直接引用（構造器層之外） | 登記為未調用構造器 |
| --- | ---: | ---: | ---: | ---: | ---: |
| C2S | 181 | 181 | 181 | — | — |
| S2C | 229 | 229 | 226 | 6 | 58（編號），另見下方 229、230 |

**S2C 文件缺列 3 個**：178、179、266。已人工核對：分別列於 `PROTOCOL_SPEC.md` 的 `CBulaComponent` 段（約 L655）與 `CStageClearComponent` 段（約 L660），非首欄表格。

## 已核對的更正

1. **S2C 197** 非「無發送點」。`buildS2C197ItemTemplateTable` 由 `server/src/server/handlers/context.ts:655`、`server/src/server/admin.ts:587`、`:805` 呼叫，為有生產路徑的封包。
2. **S2C 63** 有構造器 `buildS2C63DefaultItemTable`，但**無生產呼叫**（僅 `server/tests/` 與 `unsent-builders` 登記，分類 `unverified-trigger`）。
3. **S2C 228、229、230** 共用構造器 `buildS2C228ChatNotice(opcode, flag, msg)`（`server/src/server/packets/auth.ts:554`），該構造器**無生產呼叫**，僅 `server/tests/protocol.test.ts:4953` 使用。因此三者實際上都是「僅構造器、無生產發送」。`unsent-builders.test.ts` 以**函式名**登記，而 229、230 並非獨立函式，無法另立鍵（新增鍵會使測試失敗）。因此已於 228 的登記理由中註明三者共用同一構造器（經使用者決定補登記）。

## 直接引用（構造器層之外）的 6 個 S2C

| op | 名稱 | 直接引用位置 |
| ---: | --- | --- |
| 0 | GUILD_ICON_HELLO_OR_STAGE_HOOK | `server/src/server/session.ts` |
| 5 | CHECK_ID_RESULT | `server/src/server/handlers/auth.ts` |
| 6 | REGISTER_RESULT | `server/src/server/handlers/auth.ts` |
| 19 | CHARACTER_INFO_SYNC | `server/src/server/handlers/shop.ts` |
| 137 | GAME_BOMB_EXPLODE_OR_LOAD_DONE | `server/src/server/rooms.ts` |
| 144 | GAME_PLAYER_EVENT | `server/src/server/handlers/game.ts` |

其餘 S2C 皆經 `server/src/server/packets/` 內的構造器發送。

## 登記為未調用構造器（server/tests/unsent-builders.test.ts）

共 58 個編號，與直接引用的 6 個無交集。分類：`tw-disabled` 8、`not-owned-by-server` 9、`no-op-by-spec` 1、`unverified-trigger` 40。詳見下表 `unsent-builder disposition` 欄。

加上 229、230（同屬 `buildS2C228ChatNotice`）合計 **60 個 S2C opcode 目前只有無生產呼叫的構造器**。

```
## C2S

- opcodes: 181
- C2S: server-side receive/dispatch (the server never sends C2S opcodes; send-site column not applicable)
- server reference (any `C2S_OP.NAME` use): 181
- documented row in PROTOCOL_SPEC/NATIVE (first cell): 181

| op | name | direct ref outside builder layer | referenced | documented | unsent-builder disposition |
| --- | --- | --- | --- | --- | --- |
| 0 | BOOT_RESOURCE_CRC_CHECK | n/a (receive) | yes | yes | |
| 2 | LOGIN_REQUEST | n/a (receive) | yes | yes | |
| 3 | CHECK_CHAR_ID_AVAILABILITY | n/a (receive) | yes | yes | |
| 4 | CREATE_ACCOUNT_REQUEST | n/a (receive) | yes | yes | |
| 5 | SELECT_CHANNEL_SERVER | n/a (receive) | yes | yes | |
| 6 | ENTER_CHANNEL_AUTH | n/a (receive) | yes | yes | |
| 7 | CLIENT_DIAGNOSTIC_LOG | n/a (receive) | yes | yes | |
| 8 | CRASH_DUMP_CHUNK_UPLOAD | n/a (receive) | yes | yes | |
| 9 | CLIENT_CHECKSUM_REPORT | n/a (receive) | yes | yes | |
| 10 | FORCE_KICK_DUPLICATE_LOGIN | n/a (receive) | yes | yes | |
| 11 | WEB_TOKEN_LOGIN | n/a (receive) | yes | yes | |
| 12 | ACCOUNT_DATA_ACK | n/a (receive) | yes | yes | |
| 13 | LEAVE_CHANNEL_TO_SELECT_SERVER | n/a (receive) | yes | yes | |
| 14 | KEEPALIVE_PING | n/a (receive) | yes | yes | |
| 15 | REFRESH_CHANNEL_POPULATION | n/a (receive) | yes | yes | |
| 16 | GLOBAL_OR_COMMAND_CHAT | n/a (receive) | yes | yes | |
| 20 | WHISPER_CHAT | n/a (receive) | yes | yes | |
| 21 | INVITE_USER_TO_ROOM_OR_EXCHANGE | n/a (receive) | yes | yes | |
| 22 | STAGE_CHAT | n/a (receive) | yes | yes | |
| 27 | FETCH_GUILD_ICON_VIA_ICON_SOCKET | n/a (receive) | yes | yes | |
| 28 | FETCH_GUILD_ICON_PRIMARY | n/a (receive) | yes | yes | |
| 29 | CHANGE_PASSWORD | n/a (receive) | yes | yes | |
| 31 | CHANNEL_REAUTH_CREDENTIALS | n/a (receive) | yes | yes | |
| 32 | CLIENT_SETTINGS_SYNC | n/a (receive) | yes | yes | |
| 34 | CHECK_REGISTER_ID_OR_PT_ID | n/a (receive) | yes | yes | |
| 35 | REGISTER_ACCOUNT_AND_PT_ID | n/a (receive) | yes | yes | |
| 36 | REGISTER_PT_ID | n/a (receive) | yes | yes | |
| 37 | STAGE_TRANSITION_REQUEST | n/a (receive) | yes | yes | |
| 38 | SHOP_SERVER_AUTH | n/a (receive) | yes | yes | |
| 40 | REQUEST_PERMISSION_TABLE | n/a (receive) | yes | yes | |
| 44 | REQUEST_QUEST_DATA | n/a (receive) | yes | yes | |
| 46 | RECOVER_PASSWORD_QUERY | n/a (receive) | yes | yes | |
| 47 | CHECK_SSN | n/a (receive) | yes | yes | |
| 64 | REQUEST_ONLINE_USER_LIST | n/a (receive) | yes | yes | |
| 65 | SAVE_MY_PAGE_PROFILE | n/a (receive) | yes | yes | |
| 66 | QUERY_USER_INFO | n/a (receive) | yes | yes | |
| 67 | QUERY_ROOM_DETAIL | n/a (receive) | yes | yes | |
| 68 | FIND_USER | n/a (receive) | yes | yes | |
| 69 | QUERY_GUILD_ICON_META | n/a (receive) | yes | yes | |
| 70 | EXCHANGE_INVITE_ACTION | n/a (receive) | yes | yes | |
| 71 | CHANNEL_CHAT_TOGGLE | n/a (receive) | yes | yes | |
| 72 | SPEAKER_MEGAPHONE_SEND | n/a (receive) | yes | yes | |
| 73 | SET_LOCAL_CHAR_TYPE | n/a (receive) | yes | yes | |
| 74 | SET_PREMIUM_ITEM_STATUS | n/a (receive) | yes | yes | |
| 75 | CREATE_ROOM | n/a (receive) | yes | yes | |
| 76 | JOIN_ROOM | n/a (receive) | yes | yes | |
| 77 | QUICK_JOIN_ROOM | n/a (receive) | yes | yes | |
| 78 | LEAVE_ROOM | n/a (receive) | yes | yes | |
| 79 | FOLLOW_USER_INTO_ROOM | n/a (receive) | yes | yes | |
| 80 | REQUEST_FRIEND_OR_GUILD_LIST | n/a (receive) | yes | yes | |
| 81 | CREATE_PRACTICE_ROOM | n/a (receive) | yes | yes | |
| 82 | RETURN_FROM_SHOP_OR_MARKET | n/a (receive) | yes | yes | |
| 83 | LOBBY_CREATE_READY_ACK | n/a (receive) | yes | yes | |
| 84 | UPDATE_ROOM_SETTINGS | n/a (receive) | yes | yes | |
| 86 | TOGGLE_READY_STATE | n/a (receive) | yes | yes | |
| 87 | CHANGE_ROOM_MAP | n/a (receive) | yes | yes | |
| 88 | SELECT_SLOT_COLOR_TEAM | n/a (receive) | yes | yes | |
| 89 | SELECT_SLOT_CHARACTER | n/a (receive) | yes | yes | |
| 90 | TOGGLE_SLOT_OPEN_MASK | n/a (receive) | yes | yes | |
| 91 | KICK_ROOM_PLAYER | n/a (receive) | yes | yes | |
| 92 | VOTE_KICK_ACK | n/a (receive) | yes | yes | |
| 93 | START_MATCH_REQUEST | n/a (receive) | yes | yes | |
| 94 | CHANGE_ROOM_TITLE_OR_EXCHANGE_CHAT | n/a (receive) | yes | yes | |
| 95 | ROOM_SLOT_EQUIP_SYNC | n/a (receive) | yes | yes | |
| 96 | ADJUST_PRACTICE_AI_LEVEL | n/a (receive) | yes | yes | |
| 97 | TEAM_CHAT | n/a (receive) | yes | yes | |
| 98 | STAGE_SLOT_HOLD_FLAG | n/a (receive) | yes | yes | |
| 99 | ROOM_QUICK_ACCESSORY_SYNC | n/a (receive) | yes | yes | |
| 100 | EXCHANGE_STAGE_ACTION | n/a (receive) | yes | yes | |
| 101 | EXCHANGE_ENTER_TARGET | n/a (receive) | yes | yes | |
| 103 | MY_PAGE_AVATAR_OR_GUILD_REQ | n/a (receive) | yes | yes | |
| 104 | PREVIEW_ROOM_INFO | n/a (receive) | yes | yes | |
| 105 | REPORT_PLAYER | n/a (receive) | yes | yes | |
| 106 | REFRESH_INVENTORY | n/a (receive) | yes | yes | |
| 107 | GAME_PLACE_BOMB | n/a (receive) | yes | yes | |
| 108 | GAME_BOMB_MOVE_OR_PUSH | n/a (receive) | yes | yes | |
| 109 | GAME_BOMB_EXPLODE | n/a (receive) | yes | yes | |
| 110 | GAME_BOMB_CHAIN_SYNC | n/a (receive) | yes | yes | |
| 111 | GAME_TRAP_OR_ITEM_TRIGGER | n/a (receive) | yes | yes | |
| 112 | GAME_DESTROY_TILE | n/a (receive) | yes | yes | |
| 113 | GAME_PLAYER_EVENT_ACTION | n/a (receive) | yes | yes | |
| 114 | STAGE_CLEAR_MAP_SYNC | n/a (receive) | yes | yes | |
| 115 | NPC_STATE_SYNC_115 | n/a (receive) | yes | yes | |
| 116 | NPC_ACTION_FLAG | n/a (receive) | yes | yes | |
| 117 | NPC_SCRIPT_EMOTE | n/a (receive) | yes | yes | |
| 118 | NPC_AI_EVENT | n/a (receive) | yes | yes | |
| 119 | NPC_BOSS_OR_GHOST_ACTION | n/a (receive) | yes | yes | |
| 120 | GAME_THROW_DART | n/a (receive) | yes | yes | |
| 121 | GAME_KICK_BOMB | n/a (receive) | yes | yes | |
| 122 | GAME_CHAT_BALLOON | n/a (receive) | yes | yes | |
| 123 | GAME_BUBBLE_POP_NEEDLE | n/a (receive) | yes | yes | |
| 125 | GAME_SPAWN_ACK | n/a (receive) | yes | yes | |
| 126 | GAME_SUDDEN_DEATH_STAGE | n/a (receive) | yes | yes | |
| 127 | GAME_CLIENT_LOAD_COMPLETE | n/a (receive) | yes | yes | |
| 128 | STAGE_CLEAR_CHECKPOINT | n/a (receive) | yes | yes | |
| 129 | SUBSTAGE_BONUS_LOAD_READY | n/a (receive) | yes | yes | |
| 130 | SUBSTAGE_CHANGE_LOAD_READY | n/a (receive) | yes | yes | |
| 131 | GAME_SPAWN_DROPPED_ITEMS | n/a (receive) | yes | yes | |
| 132 | GAME_SPAWN_TILE_ITEM_BATCH | n/a (receive) | yes | yes | |
| 133 | GAME_SPAWN_TIMED_TILE_ITEM | n/a (receive) | yes | yes | |
| 134 | GAME_THROW_OR_DROP_ITEM | n/a (receive) | yes | yes | |
| 135 | GAME_LATENCY_TIMING_SYNC | n/a (receive) | yes | yes | |
| 136 | NET_SYNC_CREATE_OBJECT | n/a (receive) | yes | yes | |
| 137 | NET_SYNC_DESTROY_OBJECT | n/a (receive) | yes | yes | |
| 138 | GAME_BATCH_DESTROY_TILES | n/a (receive) | yes | yes | |
| 139 | BULA_CAPTURE_TERRITORY | n/a (receive) | yes | yes | |
| 140 | BULA_REQUEST_BOARD_SYNC | n/a (receive) | yes | yes | |
| 141 | GAME_ITEM_SYNC_MISMATCH | n/a (receive) | yes | yes | |
| 142 | GAME_PICKUP_ITEM | n/a (receive) | yes | yes | |
| 143 | GAME_INTEGRITY_WARNING_LOG | n/a (receive) | yes | yes | |
| 144 | GAME_PLAYER_ELIMINATED | n/a (receive) | yes | yes | |
| 145 | GAME_MATCH_START_READY_ACK | n/a (receive) | yes | yes | |
| 146 | TIMEBOMB_ACTION | n/a (receive) | yes | yes | |
| 147 | P2P_DIRECT_CONNECT_ACK | n/a (receive) | yes | yes | |
| 148 | GAME_DIAGNOSTIC_REPORT | n/a (receive) | yes | yes | |
| 149 | REQUEST_UDP_SERVER_RELAY | n/a (receive) | yes | yes | |
| 150 | PREPARE_CHAR_SELECT_SYNC_ACK | n/a (receive) | yes | yes | |
| 153 | STAGE_CLEAR_FINISH | n/a (receive) | yes | yes | |
| 261 | LOBBY_STAGE_ENTER_ACK | n/a (receive) | yes | yes | |
| 269 | SHOP_OPEN_OR_TAB_READY | n/a (receive) | yes | yes | |
| 270 | SHOP_BUY_ITEM | n/a (receive) | yes | yes | |
| 271 | INVENTORY_DELETE_ITEM | n/a (receive) | yes | yes | |
| 273 | EQUIP_BATCH_SYNC | n/a (receive) | yes | yes | |
| 274 | EQUIP_OR_UNEQUIP_ITEM | n/a (receive) | yes | yes | |
| 275 | SET_CUSTOM_ITEM_META_TEXT | n/a (receive) | yes | yes | |
| 276 | REQUEST_SHOP_CATALOG_FXSTOCK | n/a (receive) | yes | yes | |
| 277 | REFRESH_CASH_BALANCE | n/a (receive) | yes | yes | |
| 278 | REQUEST_STRING_TABLE | n/a (receive) | yes | yes | |
| 279 | SHOP_GIFT_OR_PRESENT_ITEM | n/a (receive) | yes | yes | |
| 280 | REDEEM_COUPON | n/a (receive) | yes | yes | |
| 281 | REQUEST_PACKAGE_MAP | n/a (receive) | yes | yes | |
| 282 | QUICK_ACTION_ACK | n/a (receive) | yes | yes | |
| 283 | INVENTORY_RESELL_ITEM | n/a (receive) | yes | yes | |
| 284 | NEXON_CLUB_OR_COMPAT_WHISPER | n/a (receive) | yes | yes | |
| 285 | QMARK_SPIN_DRAW | n/a (receive) | yes | yes | |
| 286 | USE_BOX_OR_ITEM_COUPON | n/a (receive) | yes | yes | |
| 288 | SHOP_CART_CHECKOUT_SAVE_FXITEM | n/a (receive) | yes | yes | |
| 289 | QUERY_USER_PAGE_PROFILE | n/a (receive) | yes | yes | |
| 290 | QUERY_COUPLE_AVATAR_PAGE | n/a (receive) | yes | yes | |
| 292 | SAVE_COUPLE_MESSAGE | n/a (receive) | yes | yes | |
| 293 | QUERY_COUPLE_MESSAGE | n/a (receive) | yes | yes | |
| 294 | LOBBY_STATS_CHECK | n/a (receive) | yes | yes | |
| 295 | SHOP_ENTRY_SYNC_ACK | n/a (receive) | yes | yes | |
| 296 | REFRESH_LOBBY_SOCIAL_LISTS | n/a (receive) | yes | yes | |
| 297 | MEMO_SEND | n/a (receive) | yes | yes | |
| 298 | MEMO_LIST_INBOX | n/a (receive) | yes | yes | |
| 299 | MEMO_DELETE_ONE | n/a (receive) | yes | yes | |
| 300 | MEMO_DELETE | n/a (receive) | yes | yes | |
| 301 | LOBBY_VERIFY_ACK | n/a (receive) | yes | yes | |
| 302 | COUPLE_PAGE_SYNC_ACK | n/a (receive) | yes | yes | |
| 303 | STAGE_EQUIP_REFRESH_ACK | n/a (receive) | yes | yes | |
| 304 | COUPLE_PROPOSE | n/a (receive) | yes | yes | |
| 305 | COUPLE_PROPOSAL_REPLY | n/a (receive) | yes | yes | |
| 306 | COUPLE_DIVORCE | n/a (receive) | yes | yes | |
| 307 | GACHAPON_SPIN | n/a (receive) | yes | yes | |
| 308 | CLOSE_GACHAPON_OR_BASKET_UI | n/a (receive) | yes | yes | |
| 309 | SHOP_BUY_ITEM_WITH_PASSWORD | n/a (receive) | yes | yes | |
| 310 | SHOP_SLOT_CONFIRM | n/a (receive) | yes | yes | |
| 311 | REQUEST_LOCAL_GUILD_AND_USER_SYNC | n/a (receive) | yes | yes | |
| 312 | MAGIC_BASKET_SPIN | n/a (receive) | yes | yes | |
| 313 | MAGIC_BASKET_QUERY_POOL | n/a (receive) | yes | yes | |
| 314 | MAGIC_BASKET_QUERY_CONTENTS | n/a (receive) | yes | yes | |
| 315 | MAGIC_BASKET_QUERY_ITEM | n/a (receive) | yes | yes | |
| 316 | SINGLE_SERVER_ENTER_SHOP | n/a (receive) | yes | yes | |
| 317 | LEAVE_SHOP | n/a (receive) | yes | yes | |
| 318 | SHOP_MODE_2_NOTIFY | n/a (receive) | yes | yes | |
| 320 | SERVER_PING_ECHO_REPLY | n/a (receive) | yes | yes | |
| 321 | USER_MARKET_ENTER | n/a (receive) | yes | yes | |
| 322 | NEXON_CLUB_OR_COMPAT_SPEAKER | n/a (receive) | yes | yes | |
| 323 | CHECK_USER_MARKET_AVAILABLE | n/a (receive) | yes | yes | |
| 324 | USER_MARKET_LEAVE | n/a (receive) | yes | yes | |
| 325 | USER_MARKET_CATEGORY_FILTER | n/a (receive) | yes | yes | |
| 326 | USER_MARKET_BUY_OR_BID | n/a (receive) | yes | yes | |
| 327 | USER_MARKET_CANCEL_LISTING | n/a (receive) | yes | yes | |
| 328 | USER_MARKET_SEARCH | n/a (receive) | yes | yes | |
| 329 | EXCHANGE_CASH_TO_LUCCI | n/a (receive) | yes | yes | |
| 330 | USER_MARKET_CLAIM_ITEM | n/a (receive) | yes | yes | |
| 332 | TELEMETRY_REPLY_332 | n/a (receive) | yes | yes | |
| 333 | TELEMETRY_REPLY_333 | n/a (receive) | yes | yes | |
| 337 | GM_COMMAND | n/a (receive) | yes | yes | |
| 338 | CHANNEL_POST_SYNC_ACK | n/a (receive) | yes | yes | |

## S2C

- opcodes: 229
- direct reference outside the builder layer (server/src/server/packets, server/src/protocol): 6
- other S2C opcodes are sent through a builder in server/src/server/packets (see the unsent-builder column for uncalled builders)
- server reference (any `S2C_OP.NAME` use): 229
- documented row in PROTOCOL_SPEC (first cell): 226
- listed as unsent builder (server/tests/unsent-builders.test.ts, by opcode number): 58

| op | name | direct ref outside builder layer | referenced | documented | unsent-builder disposition |
| --- | --- | --- | --- | --- | --- |
| 0 | GUILD_ICON_HELLO_OR_STAGE_HOOK | yes | yes | yes |  |
| 1 | MULTISVR_RESOURCE_SYNC | no (via builder) | yes | yes |  |
| 2 | SYS_STRINGS_RESOURCE_SYNC | no (via builder) | yes | yes |  |
| 4 | LOGIN_RESULT | no (via builder) | yes | yes |  |
| 5 | CHECK_ID_RESULT | yes | yes | yes |  |
| 6 | REGISTER_RESULT | yes | yes | yes |  |
| 7 | CHANNEL_REDIRECT | no (via builder) | yes | yes |  |
| 9 | CRASH_DUMP_CHUNK_ACK | no (via builder) | yes | yes |  |
| 10 | CHANNEL_LIST_SYNC | no (via builder) | yes | yes |  |
| 11 | LOGIN_SERVER_NOTICE | no (via builder) | yes | yes |  |
| 12 | CHANNEL_POPULATION_LIST | no (via builder) | yes | yes |  |
| 13 | ENTER_LOBBY_STAGE | no (via builder) | yes | yes |  |
| 14 | PING_REPLY_14 | no (via builder) | yes | yes | unverified-trigger |
| 15 | GUILD_USER_ONLY_NOTICE | no (via builder) | yes | yes | unverified-trigger |
| 16 | SHOP_ENTER_INFO | no (via builder) | yes | yes |  |
| 17 | FORCE_LOGOUT_OR_DISCONNECT | no (via builder) | yes | yes |  |
| 18 | KEEPALIVE_PONG | no (via builder) | yes | yes |  |
| 19 | CHARACTER_INFO_SYNC | yes | yes | yes |  |
| 20 | GUILD_ICON_SERVERS | no (via builder) | yes | yes |  |
| 21 | CHAT_MESSAGE | no (via builder) | yes | yes |  |
| 22 | WHISPER_OR_BROADCAST_STATUS | no (via builder) | yes | yes | unverified-trigger |
| 23 | WHISPER_MESSAGE | no (via builder) | yes | yes |  |
| 24 | WHISPER_ERROR | no (via builder) | yes | yes |  |
| 25 | ROOM_INVITE_RECEIVED | no (via builder) | yes | yes |  |
| 26 | ANNOUNCEMENT_BANNER | no (via builder) | yes | yes |  |
| 27 | EVENT_FLAG_NOTICE | no (via builder) | yes | yes | unverified-trigger |
| 28 | CHAT_POPUP_NOTICE | no (via builder) | yes | yes | unverified-trigger |
| 29 | EVENT_NOTICE_DIALOG | no (via builder) | yes | yes |  |
| 31 | CHAT_STRING_LIST | no (via builder) | yes | yes | unverified-trigger |
| 32 | CHANNEL_ERROR | no (via builder) | yes | yes |  |
| 33 | GUILD_ICON_DATA | no (via builder) | yes | yes |  |
| 34 | PASSWORD_CHANGE_RESULT | no (via builder) | yes | yes |  |
| 48 | SHOP_REDIRECT | no (via builder) | yes | yes |  |
| 49 | SYSTEM_CHAT_TEXT | no (via builder) | yes | yes |  |
| 50 | PERMISSION_TABLE | no (via builder) | yes | yes |  |
| 52 | SERVER_PARAM_SYNC_52 | no (via builder) | yes | yes | unverified-trigger |
| 53 | CURSE_FILTER_RESOURCE_SYNC | no (via builder) | yes | yes |  |
| 57 | EVENT_SCHEDULE_TABLE | no (via builder) | yes | yes | unverified-trigger |
| 58 | RARE_PRIZE_BROADCAST | no (via builder) | yes | yes |  |
| 59 | LOGIN_ALERT_MESSAGE | no (via builder) | yes | yes | unverified-trigger |
| 60 | CONFIG_KV_SYNC | no (via builder) | yes | yes | unverified-trigger |
| 61 | PASSWORD_RECOVERY_RESULT | no (via builder) | yes | yes |  |
| 62 | SSN_CHECK_RESULT | no (via builder) | yes | yes |  |
| 63 | DEFAULT_ITEM_TABLE | no (via builder) | yes | yes | unverified-trigger |
| 65 | GUILD_ICON_META | no (via builder) | yes | yes |  |
| 66 | FRIEND_OR_GUILD_USER_LIST | no (via builder) | yes | yes |  |
| 67 | ROOM_ENTER_CANCEL | no (via builder) | yes | yes | unverified-trigger |
| 69 | ONLINE_USER_LIST | no (via builder) | yes | yes |  |
| 70 | USER_INFO_RESULT | no (via builder) | yes | yes |  |
| 71 | FIND_USER_RESULT | no (via builder) | yes | yes |  |
| 72 | INTERACTION_INVITE_DISPATCH | no (via builder) | yes | yes | tw-disabled |
| 73 | EXCHANGE_INVITE_EVENT | no (via builder) | yes | yes |  |
| 75 | USER_REFRESH_TRIGGER | no (via builder) | yes | yes | unverified-trigger |
| 76 | CHANNEL_VERSION_CHECK | no (via builder) | yes | yes | unverified-trigger |
| 77 | SPEAKER_BANNER | no (via builder) | yes | yes |  |
| 78 | PRESET_NAME_LIST | no (via builder) | yes | yes | unverified-trigger |
| 79 | CREATE_ROOM_RESULT | no (via builder) | yes | yes |  |
| 80 | JOIN_ROOM_RESULT | no (via builder) | yes | yes |  |
| 81 | QUICK_JOIN_RESULT | no (via builder) | yes | yes |  |
| 82 | LOBBY_ROOM_ADDED | no (via builder) | yes | yes |  |
| 83 | LOBBY_ROOM_DETAIL | no (via builder) | yes | yes |  |
| 84 | LOBBY_ROOM_UPDATED | no (via builder) | yes | yes |  |
| 85 | LOBBY_ROOM_DELTA | no (via builder) | yes | yes |  |
| 86 | LOBBY_ROOM_REMOVED | no (via builder) | yes | yes |  |
| 87 | GUILD_TEAM_SCORES | no (via builder) | yes | yes | unverified-trigger |
| 88 | PRACTICE_ROOM_RESULT | no (via builder) | yes | yes |  |
| 89 | STATUS_VALUE_89 | no (via builder) | yes | yes | unverified-trigger |
| 93 | ROOM_INFO_CHANGED | no (via builder) | yes | yes |  |
| 99 | STAGE_REDIRECT | no (via builder) | yes | yes |  |
| 102 | ROOM_SLOT_JOIN | no (via builder) | yes | yes |  |
| 103 | ROOM_SLOT_LEAVE_OR_SHOP_SYNC | no (via builder) | yes | yes |  |
| 104 | ROOM_SLOT_AVATAR | no (via builder) | yes | yes |  |
| 105 | ROOM_SLOT_COLOR_TEAM | no (via builder) | yes | yes |  |
| 106 | ROOM_SLOT_CHARACTER | no (via builder) | yes | yes |  |
| 107 | ROOM_SLOT_OPEN_MASK | no (via builder) | yes | yes |  |
| 108 | PRACTICE_AI_LEVEL | no (via builder) | yes | yes |  |
| 109 | ROOM_MAP_CHANGE | no (via builder) | yes | yes |  |
| 110 | ROOM_VOTE_KICK_PROMPT | no (via builder) | yes | yes |  |
| 111 | ROOM_VOTE_KICK_STATUS | no (via builder) | yes | yes |  |
| 112 | ROOM_START_STATUS | no (via builder) | yes | yes |  |
| 113 | GAME_START_MATCH | no (via builder) | yes | yes |  |
| 114 | ROOM_TITLE_CHANGE | no (via builder) | yes | yes |  |
| 115 | ROOM_SLOT_EQUIP_SYNC | no (via builder) | yes | yes |  |
| 116 | ROOM_BAN_CHIEF_OR_START_WARN | no (via builder) | yes | yes |  |
| 117 | ROOM_BAN_CAUSE_NO_CHIEF | no (via builder) | yes | yes |  |
| 118 | LADDER_WAIT | no (via builder) | yes | yes | tw-disabled |
| 119 | LADDER_CANCEL | no (via builder) | yes | yes | tw-disabled |
| 120 | CHAT_SLOT_NOTICE | no (via builder) | yes | yes |  |
| 121 | ROOM_QUICK_ACCESSORY_LIST | no (via builder) | yes | yes |  |
| 122 | ADMIN_BROADCAST | no (via builder) | yes | yes |  |
| 123 | STAGE_SLOT_FLAGS | no (via builder) | yes | yes | unverified-trigger |
| 124 | ROOM_START_RESTRICTION | no (via builder) | yes | yes | unverified-trigger |
| 125 | GAME_ENABLE_UDP_RELAY_PEER | no (via builder) | yes | yes |  |
| 126 | EXCHANGE_UI_STATE | no (via builder) | yes | yes |  |
| 127 | EXCHANGE_EVENT | no (via builder) | yes | yes |  |
| 128 | EXCHANGE_OFFER_CONTAINER | no (via builder) | yes | yes |  |
| 129 | EXCHANGE_EQUIP_LIST | no (via builder) | yes | yes |  |
| 131 | EVENT_2004_NOTICE | no (via builder) | yes | yes | unverified-trigger |
| 133 | SESSION_SLOT_PAIRS | no (via builder) | yes | yes | unverified-trigger |
| 134 | SESSION_STATE_134 | no (via builder) | yes | yes | unverified-trigger |
| 135 | GAME_INIT_SYNC | no (via builder) | yes | yes |  |
| 136 | GAME_SLOT_LOAD_READY | no (via builder) | yes | yes |  |
| 137 | GAME_BOMB_EXPLODE_OR_LOAD_DONE | yes | yes | yes |  |
| 138 | GAME_BOMB_PLACE | no (via builder) | yes | yes |  |
| 139 | GAME_BOMB_MOVE | no (via builder) | yes | yes |  |
| 140 | GAME_BOMB_CHAIN | no (via builder) | yes | yes |  |
| 141 | GAME_ITEM_PICKUP | no (via builder) | yes | yes |  |
| 142 | GAME_TILE_DESTROY | no (via builder) | yes | yes |  |
| 144 | GAME_PLAYER_EVENT | yes | yes | yes |  |
| 145 | GAME_THROW_DART | no (via builder) | yes | yes |  |
| 146 | GAME_KICK_BOMB | no (via builder) | yes | yes |  |
| 148 | GAME_MATCH_END_RESULT | no (via builder) | yes | yes |  |
| 149 | GAME_PLAYER_DISCONNECTED | no (via builder) | yes | yes |  |
| 150 | STAGE_CLEAR_MAP_PROMPT | no (via builder) | yes | yes |  |
| 151 | GAME_ITEM_BATCH_SPAWN | no (via builder) | yes | yes |  |
| 152 | SURVIVAL_ALERT | no (via builder) | yes | yes |  |
| 153 | GAME_RETURN_TO_ROOM | no (via builder) | yes | yes |  |
| 154 | GAME_BUBBLE_POP_NEEDLE | no (via builder) | yes | yes |  |
| 155 | RABBIT_CATCH_SCORES | no (via builder) | yes | yes |  |
| 156 | GAME_SLOT_SIGNED_STATUS | no (via builder) | yes | yes |  |
| 157 | GAME_SUDDEN_DEATH_STAGE | no (via builder) | yes | yes |  |
| 158 | GAME_REBIRTH_TO_GHOST | no (via builder) | yes | yes |  |
| 159 | SURVIVAL_SCORE | no (via builder) | yes | yes |  |
| 160 | STAGE_CLEAR_STATE_160 | no (via builder) | yes | yes |  |
| 161 | STAGE_CLEAR_STATE_161 | no (via builder) | yes | yes |  |
| 164 | GAME_SYNC_164 | no (via builder) | yes | yes |  |
| 165 | ROOM_QUICK_ITEM_OR_GAME_SYNC | no (via builder) | yes | yes |  |
| 166 | GAME_SUBSTAGE_LOAD | no (via builder) | yes | yes |  |
| 167 | GAME_TICK_SLOTS | no (via builder) | yes | yes | not-owned-by-server |
| 168 | GAME_LATENCY_FREEZE_WARN | no (via builder) | yes | yes | not-owned-by-server |
| 169 | GAME_BATCH_STATE_169 | no (via builder) | yes | yes | not-owned-by-server |
| 170 | GAME_TIMED_ITEM_SPAWN | no (via builder) | yes | yes |  |
| 171 | GAME_ITEM_THROW_TRANSFER | no (via builder) | yes | yes |  |
| 173 | GAME_RLE_TILE_UPDATE | no (via builder) | yes | yes | not-owned-by-server |
| 174 | GAME_WORD_VALUE_174 | no (via builder) | yes | yes | not-owned-by-server |
| 175 | NET_SYNC_OBJECT_CREATE | no (via builder) | yes | yes |  |
| 176 | NET_SYNC_OBJECT_OWNER | no (via builder) | yes | yes |  |
| 177 | NET_SYNC_OBJECT_DESTROY | no (via builder) | yes | yes |  |
| 178 | BULA_TERRITORY_INIT | no (via builder) | yes | **no** |  |
| 179 | BULA_TERRITORY_CAPTURE | no (via builder) | yes | **no** |  |
| 180 | GAME_SPAWN_NEW_ITEM | no (via builder) | yes | yes |  |
| 181 | GAME_SPAWN_EXISTING_ITEM | no (via builder) | yes | yes | not-owned-by-server |
| 182 | GAME_START_READY_PROMPT | no (via builder) | yes | yes |  |
| 183 | TIMEBOMB_STATE | no (via builder) | yes | yes |  |
| 184 | ADMIN_CONTROL_OR_GAME_STATE | no (via builder) | yes | yes |  |
| 185 | EVENT_QUEST_POPUP | no (via builder) | yes | yes |  |
| 186 | STAGE_PAIR_186 | no (via builder) | yes | yes | unverified-trigger |
| 187 | SESSION_SLOT_187 | no (via builder) | yes | yes | unverified-trigger |
| 188 | ITEM_STAT_TABLE | no (via builder) | yes | yes | unverified-trigger |
| 189 | DYN_IMG_RESOURCE_SYNC | no (via builder) | yes | yes |  |
| 190 | GAME_BAD_NETWORK_WARN | no (via builder) | yes | yes | not-owned-by-server |
| 191 | MUTE_OR_REPORT_SLOT_ACK | no (via builder) | yes | yes |  |
| 193 | SHOP_CATALOG_FXSTOCK | no (via builder) | yes | yes |  |
| 194 | INVENTORY_SYNC | no (via builder) | yes | yes |  |
| 196 | CHAR_EQUIP_LOOKUP_TABLE | no (via builder) | yes | yes | unverified-trigger |
| 197 | ITEM_TEMPLATE_TABLE_197 | no (via builder) | yes | yes |  |
| 198 | CASH_BALANCE_UPDATE | no (via builder) | yes | yes |  |
| 199 | SHOP_BUY_RESULT | no (via builder) | yes | yes |  |
| 200 | STRING_TABLE_SYNC | no (via builder) | yes | yes |  |
| 201 | SHOP_POPUP_NOTICE | no (via builder) | yes | yes | unverified-trigger |
| 202 | SHOP_MY_PAGE_STATUS | no (via builder) | yes | yes | unverified-trigger |
| 203 | INVENTORY_INCREMENTAL_DELTA | no (via builder) | yes | yes |  |
| 204 | COUPON_OR_BOX_RESULT | no (via builder) | yes | yes |  |
| 205 | DYNMAP_INFO_SYNC | no (via builder) | yes | yes | not-owned-by-server |
| 206 | STAGE_CLEAR_SCRIPT_SYNC | no (via builder) | yes | yes | not-owned-by-server |
| 207 | CHANNEL_MODE_INFO | no (via builder) | yes | yes |  |
| 210 | PACKAGE_MAP_SYNC | no (via builder) | yes | yes |  |
| 211 | LUCCI_DELTA_SYNC | no (via builder) | yes | yes |  |
| 212 | INVENTORY_RESELL_RESULT | no (via builder) | yes | yes |  |
| 213 | SLOT_TEXT_NOTICE | no (via builder) | yes | yes | tw-disabled |
| 214 | QMARK_SPIN_RESULT | no (via builder) | yes | yes |  |
| 215 | SHOP_REMOVE_CART_ITEM | no (via builder) | yes | yes | unverified-trigger |
| 220 | USER_PAGE_AVATAR | no (via builder) | yes | yes |  |
| 221 | COUPLE_PARTNER_AVATAR | no (via builder) | yes | yes |  |
| 222 | COUPLE_PARTNER_MESSAGE | no (via builder) | yes | yes |  |
| 224 | MY_PAGE_PROFILE_RESULT | no (via builder) | yes | yes |  |
| 226 | CHAT_NOTICE_226 | no (via builder) | yes | yes | unverified-trigger |
| 227 | CHAT_NOTICE_227 | no (via builder) | yes | yes | unverified-trigger |
| 228 | CHAT_NOTICE_228 | no (via builder) | yes | yes | unverified-trigger |
| 229 | CHAT_NOTICE_229 | no (via builder) | yes | yes |  |
| 230 | CHAT_NOTICE_230 | no (via builder) | yes | yes |  |
| 231 | ROOM_PASSWORD_CHANGED | no (via builder) | yes | yes |  |
| 232 | STAGE_PAIR_232 | no (via builder) | yes | yes | unverified-trigger |
| 233 | CHAT_STATUS_233 | no (via builder) | yes | yes | unverified-trigger |
| 234 | CHAT_USER_STATUS_234 | no (via builder) | yes | yes | unverified-trigger |
| 235 | SERVER_PARAM_SYNC_235 | no (via builder) | yes | yes |  |
| 237 | STAGE_QUAD_TABLE_237 | no (via builder) | yes | yes |  |
| 238 | SHOP_PRESENT_RESULT | no (via builder) | yes | yes |  |
| 239 | LOBBY_CLEAR_LIST | no (via builder) | yes | yes | unverified-trigger |
| 240 | LOBBY_TOP_USERS | no (via builder) | yes | yes |  |
| 241 | LADDER_RANK_NOTICE | no (via builder) | yes | yes |  |
| 242 | MEMO_ACTION_ACK | no (via builder) | yes | yes |  |
| 243 | MEMO_INBOX_LIST | no (via builder) | yes | yes |  |
| 244 | MEMO_NOTIFY_244 | no (via builder) | yes | yes |  |
| 245 | MEMO_NOTIFY_245 | no (via builder) | yes | yes |  |
| 246 | MESSENGER_FLAG_246 | no (via builder) | yes | yes |  |
| 248 | QUEST_LOG_SYNC | no (via builder) | yes | yes |  |
| 249 | CHAT_NOP_249 | no (via builder) | yes | yes | no-op-by-spec |
| 250 | COUPLE_STATE_SYNC | no (via builder) | yes | yes |  |
| 251 | COUPLE_PROPOSAL_RECEIVED | no (via builder) | yes | yes |  |
| 252 | COUPLE_RESULT | no (via builder) | yes | yes |  |
| 253 | COUPLE_STATUS_253 | no (via builder) | yes | yes | unverified-trigger |
| 254 | COUPLE_DIVORCE_NOTICE | no (via builder) | yes | yes |  |
| 255 | GACHAPON_RESULT | no (via builder) | yes | yes |  |
| 256 | LOCAL_USER_GUILD_SYNC | no (via builder) | yes | yes |  |
| 257 | MAGIC_BASKET_RESULT | no (via builder) | yes | yes |  |
| 258 | MAGIC_BASKET_POOL | no (via builder) | yes | yes |  |
| 259 | MAGIC_BASKET_CONTENTS | no (via builder) | yes | yes |  |
| 260 | STAGE_TRANSITION_ACK | no (via builder) | yes | yes |  |
| 261 | LOBBY_OR_SHOP_READY_SYNC | no (via builder) | yes | yes |  |
| 262 | SHOP_EXTRA_LIST_262 | no (via builder) | yes | yes | unverified-trigger |
| 263 | SHOP_MODE_AND_CRC | no (via builder) | yes | yes |  |
| 264 | SLOT_PERCENT_264 | no (via builder) | yes | yes |  |
| 265 | SERVER_PING_ECHO | no (via builder) | yes | yes |  |
| 266 | STAGE_CLEAR_COMPLETE_PROMPT | no (via builder) | yes | **no** |  |
| 267 | NOTICE_STRING_LIST_267 | no (via builder) | yes | yes |  |
| 268 | STAGE_TRIPLE_STAT_LIST | no (via builder) | yes | yes | unverified-trigger |
| 269 | USER_MARKET_STATUS | no (via builder) | yes | yes |  |
| 276 | EXCHANGE_LUCCI_RESULT | no (via builder) | yes | yes |  |
| 278 | USER_MARKET_EXPIRED_NOTICE | no (via builder) | yes | yes | tw-disabled |
| 279 | USER_MARKET_SOLD_NOTICE | no (via builder) | yes | yes | tw-disabled |
| 281 | TELEMETRY_CHALLENGE_281 | no (via builder) | yes | yes |  |
| 282 | STAGE_U32_LIST_282 | no (via builder) | yes | yes |  |
| 283 | STAGE_U32_PAIR_LIST_283 | no (via builder) | yes | yes |  |
| 284 | TELEMETRY_CHALLENGE_284 | no (via builder) | yes | yes |  |
| 286 | NEXON_CLUB_DIALOG_PROMPT | no (via builder) | yes | yes | tw-disabled |
| 287 | CHAT_STRING_287 | no (via builder) | yes | yes | tw-disabled |
| 288 | CHAT_DETAIL_288 | no (via builder) | yes | yes | unverified-trigger |
| 289 | LADDER_RESTRICT_STATUS | no (via builder) | yes | yes |  |
```
