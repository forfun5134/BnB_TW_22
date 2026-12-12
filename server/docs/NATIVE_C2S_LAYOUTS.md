# 原生 C2S 送出端布局（自動產生）

由 `server/scripts/native-layouts/gen_table.py` 自 `CA.exe.c` 產生；請勿手動編輯。
方法與限制見 `server/scripts/native-layouts/gen_table.py` 的 docstring。已證實的錯位見 `server/docs/OPEN_ITEMS.md` 10.11。`服務器讀取` 欄為文字啟發式（strict／lenient／none），不取代逐項判斷；`none` 表示 handler 不讀取負載，`-` 表示 handler 不存在。

- 送出點總數：307；有送出點的 opcode：179／181

| op | 名稱 | 送出點 | 原生布局（每個變體一行；括號為送出函式） | 服務器讀取 |
|---:|---|---:|---|---|
| 0 | BOOT_RESOURCE_CRC_CHECK | 1 | `u32 u32 u32 u32 u32` (005A1E40) | none |
| 2 | LOGIN_REQUEST | 1 | `u8 u32 raw[n] enc_str enc_str enc_str str u8 raw[n] u32` (005D8BD8) | none |
| 3 | CHECK_CHAR_ID_AVAILABILITY | 2 | `str u8` (00496AA6)<br>`str` (00498367) | strict |
| 4 | CREATE_ACCOUNT_REQUEST | 2 | `u8 str u8 [str u8] (TW branch, 00496D15 L136092)` (00496D15)<br>`str str str str str u8 (004985CD L137249)` (004985CD) | strict |
| 5 | SELECT_CHANNEL_SERVER | 1 | `u8 u32 (sub_5CEA88(6)==0, L324969)` (0056AF39)<br>`u8 u32 u16 (sub_5CEA88(6)!=0, L324969-L324980)` (0056AF39) | strict |
| 6 | ENTER_CHANNEL_AUTH | 4 | `u8 str u32` (004C55BA, 005D8879)<br>`u8 str u32 u32 u8 u32 u32` (005D893D)<br>`u8 str u32 u8` (005D8A3F) | strict |
| 7 | CLIENT_DIAGNOSTIC_LOG | 2 | `str` (005A885A, 005D090B) | strict |
| 8 | CRASH_DUMP_CHUNK_UPLOAD | 2 | `u8 u32 raw[n]` (005D06FA)<br>`u8 u32` (005D137C) | strict |
| 9 | CLIENT_CHECKSUM_REPORT | 4 | `u32` (004B94A6, 00563721, 00566E08, 005B21B5) | strict |
| 10 | FORCE_KICK_DUPLICATE_LOGIN | 3 | `str` (00563721, 005B2878)<br>`(empty)` (00567400) | none |
| 11 | WEB_TOKEN_LOGIN | 1 | `enc_str enc_str raw[n] u32` (005D85A0) | strict |
| 12 | ACCOUNT_DATA_ACK | 1 | `u8 str str str str str u32 u32 u8` (004C667A) | none |
| 13 | LEAVE_CHANNEL_TO_SELECT_SERVER | 2 | `(empty)` (004BF661, 004C1944) | none |
| 14 | KEEPALIVE_PING | 1 | `u32 u32` (005AA9CC) | strict |
| 15 | REFRESH_CHANNEL_POPULATION | 0 | （無 CSendPacket 送出點；可能由其他路徑或對話框送出，見 OPEN_ITEMS） | none |
| 16 | GLOBAL_OR_COMMAND_CHAT | 1 | `str` (004AD598) | none |
| 20 | WHISPER_CHAT | 1 | `str str` (004AD598) | none |
| 21 | INVITE_USER_TO_ROOM_OR_EXCHANGE | 4 | `u16 u32 str u8` (004B4F83, 0055AAF0)<br>`u16 u32 str` (004DB16C, 005E9F86) | strict |
| 22 | STAGE_CHAT | 7 | `u8 str` (0044E8A1, 004B2B37, 004B3EB0, 004D3EED, 004D9A28, 004EF58C, 004F18E1) | none |
| 27 | FETCH_GUILD_ICON_VIA_ICON_SOCKET | 1 | `u32 u16` (0059A700) | none |
| 28 | FETCH_GUILD_ICON_PRIMARY | 1 | `u32 u16` (0059B5A2) | min-guard |
| 29 | CHANGE_PASSWORD | 1 | `str str (0046BABD L101522-L101547, per branch)` (0046BABD) | none |
| 31 | CHANNEL_REAUTH_CREDENTIALS | 1 | `u8 enc_str enc_str` (005D8494) | none |
| 32 | CLIENT_SETTINGS_SYNC | 1 | `u8 str str u8 u32` (0055FB0B) | none |
| 34 | CHECK_REGISTER_ID_OR_PT_ID | 2 | `u8 str` (0049A5CA, 0049A7F4) | min-guard |
| 35 | REGISTER_ACCOUNT_AND_PT_ID | 1 | `str str str str str u8 str str` (0049AB07) | strict |
| 36 | REGISTER_PT_ID | 1 | `str str u8` (0049B6E4) | strict |
| 37 | STAGE_TRANSITION_REQUEST | 1 | `u8 u32` (00529AFB) | strict |
| 38 | SHOP_SERVER_AUTH | 1 | `u8 u8 (str u32)×count u8 u32 (count = second u8)` (00529D8E) | strict |
| 40 | REQUEST_PERMISSION_TABLE | 0 | （無 CSendPacket 送出點；可能由其他路徑或對話框送出，見 OPEN_ITEMS） | none |
| 44 | REQUEST_QUEST_DATA | 1 | `u8 u32 u32` (00551AE2) | min-guard |
| 46 | RECOVER_PASSWORD_QUERY | 1 | `str str str (00495C32 L135215-L135250, per branch)` (00495C32) | strict |
| 47 | CHECK_SSN | 1 | `str str` (00493A3F) | strict |
| 64 | REQUEST_ONLINE_USER_LIST | 1 | `u16` (004A48F2) | strict |
| 65 | SAVE_MY_PAGE_PROFILE | 1 | `u8 str str u8 str u8 str u16 str u8` (005495CD) | strict |
| 66 | QUERY_USER_INFO | 6 | `str u8` (00465373, 0047E9F0, 004BABA0, 005BDD85)<br>`str u8 u8` (004BC193, 004BC236) | min-guard |
| 67 | QUERY_ROOM_DETAIL | 2 | `u16 u32` (004C266D, 004C50C4) | min-guard |
| 68 | FIND_USER | 4 | `str` (004AEB10, 0053DEEA, 0053DF86, 0054ABB7) | min-guard |
| 69 | QUERY_GUILD_ICON_META | 1 | `u32` (004A0321) | min-guard |
| 70 | EXCHANGE_INVITE_ACTION | 5 | `u8 str` (004ABBDE, 004AF840, 004AF840, 004AF840, 004AF840) | min-guard |
| 71 | CHANNEL_CHAT_TOGGLE（第五十回合更正：交換選取索引，非密語開關） | 1 | `u8 index` (004A63C9，唯一送出點，寫入 `dword_929D6C+120`) | strict |
| 72 | SPEAKER_MEGAPHONE_SEND | 1 | `u8 u8 str` (004A3E36) | min-guard |
| 73 | SET_LOCAL_CHAR_TYPE | 2 | `u8 u8` (004BABFF, 0054728B) | min-guard |
| 74 | SET_PREMIUM_ITEM_STATUS | 1 | `u8 u8` (005ED25A) | min-guard |
| 75 | CREATE_ROOM（第五十回合依 PyClassInformer 更正歸屬） | 4 | `u8 flag` + `str title`, flag=0 → `u8 cnt, cnt*u8`；flag≠0 → `str pw, u8 cnt, cnt*u8, u8 selIdx` (004CAC9F, 交換)<br>`str str u8 u8 slots u32` (004CB60D, 階級)<br>`str str u8 u8 slots u8 u32` (004CC28E, 任務；`u8 mode` 為 0、`u32` 為 0)<br>`str str u8 u8 slots u8 u32` (004CD379, 一般) | strict |
| 76 | JOIN_ROOM | 2 | `u16 u32 u8 str u8 u8` (004C4D93)<br>`u16 u32 u8 u8 u8` (004C7D37) | strict |
| 77 | QUICK_JOIN_ROOM | 1 | `u8 (count) (u8)×count u8 (004C83BA L180198-L180208)` (004C83BA) | strict |
| 78 | LEAVE_ROOM | 1 | `(empty)` (005AA580) | none |
| 79 | FOLLOW_USER_INTO_ROOM | 1 | `str u8 u8 u8*cnt u8 u32 (004C070B, L173640-173670, per branch)` (004C070B) | strict |
| 80 | REQUEST_FRIEND_OR_GUILD_LIST | 1 | `u16` (004A496F) | strict |
| 81 | CREATE_PRACTICE_ROOM | 1 | `u8 count, count x u8, u32 (004CCCE2 loop + trailing u32, 4CCD87-4CCD90)` (004CCCE2) | strict |
| 82 | RETURN_FROM_SHOP_OR_MARKET | 2 | `u16 u32` (00536E2E, 0057271B) | strict |
| 83 | LOBBY_CREATE_READY_ACK | 1 | `(empty)` (004B94A6) | none |
| 84 | UPDATE_ROOM_SETTINGS | 2 | `str str u8 u8` (004D688D)<br>`str str` (004D696C) | strict |
| 86 | TOGGLE_READY_STATE | 2 | `u8` (004B2350)<br>`u8 u32` (004D5B2F) | min-guard |
| 87 | CHANGE_ROOM_MAP | 2 | `u16` (004B247D)<br>`u16 u32` (004D1E59) | strict |
| 88 | SELECT_SLOT_COLOR_TEAM | 2 | `u8` (004B8475, 004D2A67) | min-guard |
| 89 | SELECT_SLOT_CHARACTER | 3 | `u8 u8` (004B8065, 004D0813, 004D2AFD) | strict |
| 90 | TOGGLE_SLOT_OPEN_MASK | 2 | `u8` (004B84FF, 004D2BB8) | min-guard |
| 91 | KICK_ROOM_PLAYER | 2 | `u32 u8` (004B4A3E, 004DAE65) | strict |
| 92 | VOTE_KICK_ACK | 2 | `u32 u8` (004B3310, 004D54B1) | min-guard |
| 93 | START_MATCH_REQUEST | 1 | `u32` (004D5DB1) | none |
| 94 | CHANGE_ROOM_TITLE_OR_EXCHANGE_CHAT | 3 | `str` (004B4F83, 004DB16C, 0055AAF0) | min-guard |
| 95 | ROOM_SLOT_EQUIP_SYNC | 6 | `u8 u8 u8 u16` (004B1A3A, 004D2716, 004EC003, 004EF58C, 004F18E1, 00557C57) | min-guard |
| 96 | ADJUST_PRACTICE_AI_LEVEL | 1 | `u8 u8` (004D0627) | min-guard |
| 97 | TEAM_CHAT | 1 | `str` (004AD598) | none |
| 98 | STAGE_SLOT_HOLD_FLAG | 1 | `u8` (004B8E1D) | strict |
| 99 | ROOM_QUICK_ACCESSORY_SYNC | 1 | `u8 u16 u32 u32 u32` (004B24F6) | min-guard |
| 100 | EXCHANGE_STAGE_ACTION | 1 | `u8` (00558142) | min-guard |
| 101 | EXCHANGE_ENTER_TARGET | 1 | `str` (0055B5B0) | strict |
| 103 | MY_PAGE_AVATAR_OR_GUILD_REQ | 1 | `u8 u8` (0054467A) | min-guard |
| 104 | PREVIEW_ROOM_INFO | 1 | `u16 u32 u8` (004BE3C5) | min-guard |
| 105 | REPORT_PLAYER | 1 | `str u16 u8 str` (00476AD6) | strict |
| 106 | REFRESH_INVENTORY | 1 | `(empty)` (0049DC34) | none |
| 107 | GAME_PLACE_BOMB | 1 | `vt+32 vt+40 vt+32 vt+32 vt+32 vt+32 vt+32 vt+32 vt+32 vt+36 vt+32 vt+100` (004E8AEF) | min-guard |
| 108 | GAME_BOMB_MOVE_OR_PUSH | 1 | `（未解析：sub_57B69C 重開點，未找到寫入；未證實為空）` (004E8DC1) | min-guard |
| 109 | GAME_BOMB_EXPLODE | 5 | `u16 u8 u8 u16` (00443339, 0044846F, 0044B172, 004EE238, 004F0C84) | strict |
| 110 | GAME_BOMB_CHAIN_SYNC | 1 | `（未解析：sub_57B69C 重開點，未找到寫入；未證實為空）` (004E8D41) | min-guard |
| 111 | GAME_TRAP_OR_ITEM_TRIGGER | 1 | `（未解析：sub_57B69C 重開點，未找到寫入；未證實為空）` (004E8BEA) | none |
| 112 | GAME_DESTROY_TILE | 1 | `（未解析：sub_57B69C 重開點，未找到寫入；未證實為空）` (004E8C5B) | min-guard |
| 113 | GAME_PLAYER_EVENT_ACTION | 14 | `u8 u16 u16 u8 u8` (00449AAA, 004EE839, 004F3C7B, 004F3D22)<br>`u8 u16 u16` (00449DEF, 004EDF1F)<br>`u8 u16 u16 u8 u8 u8` (0044B432)<br>`u8 u16 u16 u8 u8 u8 u32` (0044E498, 00508BE0, 0051D02B)<br>`u8 u16 u16 u8 u32` (0044E8A1)<br>`u8 u16 u16 u8 u8 u8 u32 u8 str u8` (0044EB32)<br>`u8 u16 u16 u32 u32` (004F3D22)<br>`u8 u16 u16 u8` (004F3D22) | min-guard |
| 114 | STAGE_CLEAR_MAP_SYNC | 1 | `u16 u16 u16 u8 u8` (0050EA21) | min-guard |
| 115 | NPC_STATE_SYNC_115 | 4 | `u16 u16` (005193BA, 0051A5D8, 0051B4A0, 0051C412) | min-guard |
| 116 | NPC_ACTION_FLAG | 1 | `u8 u16` (00518C4F) | min-guard |
| 117 | NPC_SCRIPT_EMOTE | 11 | `u16 u16 str` (0045B999, 0051FFA0)<br>`u16 u16` (0051B933, 0051BBDA, 0051C5C4, 0051C657)<br>`u16 u16 u32 u16 u16 u16` (0051D5C5)<br>`u16 u16 u8` (0051F5CD)<br>`u16 u16 u16 u16` (0051F5CD, 0051F5CD, 0051F5CD) | min-guard |
| 118 | NPC_AI_EVENT | 4 | `u8 u8 u8 u8 u8 u8` (004EA34D)<br>`u8 u8 u8 u8 u8` (004EA3CD, 004EA457)<br>`u8 u8 u8 u8 u8 u8 u16 u8 u8` (004EA4E1) | min-guard |
| 119 | NPC_BOSS_OR_GHOST_ACTION | 5 | `（未解析：sub_57B69C 重開點，未找到寫入；未證實為空）` (00522107, 00522252, 005222B5, 0052230E, 005223AF) | min-guard |
| 120 | GAME_THROW_DART | 1 | `（未解析：sub_57B69C 重開點，未找到寫入；未證實為空）` (004E8CCC) | min-guard |
| 121 | GAME_KICK_BOMB | 1 | `u8 u8 u8` (0044B89A) | min-guard |
| 122 | GAME_CHAT_BALLOON | 1 | `u8 str` (0044E413) | none |
| 123 | GAME_BUBBLE_POP_NEEDLE | 1 | `u8 u8 u8` (0044B65D) | min-guard |
| 125 | GAME_SPAWN_ACK | 1 | `u8 u8 u8 u8` (004EE3C0) | strict |
| 126 | GAME_SUDDEN_DEATH_STAGE | 1 | `u8` (004F3D22) | min-guard |
| 127 | GAME_CLIENT_LOAD_COMPLETE | 1 | `u8` (004EA2F2) | strict |
| 128 | STAGE_CLEAR_CHECKPOINT | 3 | `u8 u8 u8` (0044F803, 0044FED9, 0044FED9) | strict |
| 129 | SUBSTAGE_BONUS_LOAD_READY | 1 | `u8` (004F588D) | none |
| 130 | SUBSTAGE_CHANGE_LOAD_READY | 1 | `u8` (004F574C) | strict |
| 131 | GAME_SPAWN_DROPPED_ITEMS | 2 | `u8 u8 u8 u8` (004F1525, 004F17A1) | min-guard |
| 132 | GAME_SPAWN_TILE_ITEM_BATCH | 1 | `u8 u16 u16 u8 u16 u8 u8` (004F165D) | min-guard |
| 133 | GAME_SPAWN_TIMED_TILE_ITEM | 1 | `u8 u32 u32 u8 u8` (0050CC40) | min-guard |
| 134 | GAME_THROW_OR_DROP_ITEM | 1 | `（未解析：sub_57B69C 重開點，未找到寫入；未證實為空）` (004E8E54) | min-guard |
| 135 | GAME_LATENCY_TIMING_SYNC | 1 | `u32 u32 u32 u32 u32` (004EA8FA) | strict |
| 136 | NET_SYNC_CREATE_OBJECT | 1 | `u16 raw[n]` (00578D03) | strict |
| 137 | NET_SYNC_DESTROY_OBJECT | 1 | `u16 u32` (00579EE3) | strict |
| 138 | GAME_BATCH_DESTROY_TILES | 1 | `u8 u8 u8 u8` (004E9C99) | min-guard |
| 139 | BULA_CAPTURE_TERRITORY | 1 | `u8 u8 u8 u8 u8 u8 u8 u8` (004FAF56) | min-guard |
| 140 | BULA_REQUEST_BOARD_SYNC | 1 | `u8` (004FB764) | none |
| 141 | GAME_ITEM_SYNC_MISMATCH | 1 | `u8 u8 u8` (0058585E) | strict |
| 142 | GAME_PICKUP_ITEM | 1 | `（未解析：sub_57B69C 重開點，未找到寫入；未證實為空）` (004E8A8A) | min-guard |
| 143 | GAME_INTEGRITY_WARNING_LOG | 1 | `str u8 u8` (00587967) | min-guard |
| 144 | GAME_PLAYER_ELIMINATED | 2 | `u8` (00506A9B, 0050E5BE) | min-guard |
| 145 | GAME_MATCH_START_READY_ACK | 1 | `u8` (004EA141) | strict |
| 146 | TIMEBOMB_ACTION | 7 | `u8 u8` (0050977F)<br>`u8 str` (00509822)<br>`u8` (0050AA67, 0050B7D0, 0050BA30, 0050BBF1)<br>`u8 u32` (0050B6D7) | min-guard |
| 147 | P2P_DIRECT_CONNECT_ACK | 1 | `u8 u32 u8` (0057BEF6) | none |
| 148 | GAME_DIAGNOSTIC_REPORT | 1 | `u8 u32 u8` (004EAB99) | strict |
| 149 | REQUEST_UDP_SERVER_RELAY | 1 | `u8` (0057BEF6) | none |
| 150 | PREPARE_CHAR_SELECT_SYNC_ACK | 1 | `(empty)` (004D18B3) | none |
| 153 | STAGE_CLEAR_FINISH | 1 | `u8 u8 u8` (0050E705) | strict |
| 261 | LOBBY_STAGE_ENTER_ACK | 1 | `(empty)` (004C99DC) | none |
| 269 | SHOP_OPEN_OR_TAB_READY | 3 | `u8` (00536555, 0053885C, 00589DB9) | none |
| 270 | SHOP_BUY_ITEM | 1 | `u32` (0058EAEF) | strict |
| 271 | INVENTORY_DELETE_ITEM | 1 | `u32 u32 (sub_5CEA88(26)==0)` (0058013E)<br>`u32 str u32 (sub_5CEA88(26)!=0, L342804-L342806)` (0058013E) | strict |
| 273 | EQUIP_BATCH_SYNC | 6 | `u8 u8` (00468FCA, 0053614A, 00536271, 0053C550)<br>`u8 u8 u8 u8` (005363A0, 0054467A) | none |
| 274 | EQUIP_OR_UNEQUIP_ITEM | 4 | `u8 u8 u32 [str] (00541682; str iff v22 != &v21)` (00541682)<br>`u8 u8 u32 str (00594F84, 005BA899, 005BBB54)` (00594F84, 005BA899, 005BBB54) | strict |
| 275 | SET_CUSTOM_ITEM_META_TEXT | 1 | `u8 u8 u32 str` (0048ED44) | min-guard |
| 276 | REQUEST_SHOP_CATALOG_FXSTOCK | 1 | `(empty)` (00594353) | none |
| 277 | REFRESH_CASH_BALANCE | 1 | `(empty)` (00589D78) | none |
| 278 | REQUEST_STRING_TABLE | 1 | `(empty)` (0059449A) | none |
| 279 | SHOP_GIFT_OR_PRESENT_ITEM | 2 | `u32 str str u8 (no KR gate)` (0052C5A2)<br>`u32 str str str u8 (sub_5CDBD9(1) or (64) gate)` (0052C5A2) | strict |
| 280 | REDEEM_COUPON | 2 | `str str` (00492CD9, 00492E5C) | strict |
| 281 | REQUEST_PACKAGE_MAP | 1 | `(empty)` (005943FB) | none |
| 282 | QUICK_ACTION_ACK | 1 | `(empty)` (004DD5D3) | none |
| 283 | INVENTORY_RESELL_ITEM | 1 | `u32 u32` (0058BFE0) | strict |
| 284 | NEXON_CLUB_OR_COMPAT_WHISPER | 3 | `u8 str str` (004BCB70, 004BCB70, 004BCB70) | none |
| 285 | QMARK_SPIN_DRAW | 2 | `(empty)` (00536DB3, 005B76C2) | none |
| 286 | USE_BOX_OR_ITEM_COUPON | 1 | `u32` (005B621F) | min-guard |
| 288 | SHOP_CART_CHECKOUT_SAVE_FXITEM | 1 | `u32 u32 (u32 u32 u32)×count (0053809C, L281986-282026)` (0053809C) | strict |
| 289 | QUERY_USER_PAGE_PROFILE | 1 | `str` (00549904) | strict |
| 290 | QUERY_COUPLE_AVATAR_PAGE | 1 | `str` (0053DEEA) | min-guard |
| 292 | SAVE_COUPLE_MESSAGE | 1 | `u8 str` (005495CD) | min-guard |
| 293 | QUERY_COUPLE_MESSAGE | 1 | `str` (0053DEEA) | min-guard |
| 294 | LOBBY_STATS_CHECK | 1 | `(empty)` (004C135B) | none |
| 295 | SHOP_ENTRY_SYNC_ACK | 1 | `u8` (005365B3) | strict |
| 296 | REFRESH_LOBBY_SOCIAL_LISTS | 1 | `(empty)` (004A49D8) | none |
| 297 | MEMO_SEND | 1 | `str str str` (004810F3) | none |
| 298 | MEMO_LIST_INBOX | 3 | `str u8` (0047F58F, 005E415C, 005E415C) | strict |
| 299 | MEMO_DELETE_ONE | 1 | `str u32` (0047FDCB) | strict |
| 300 | MEMO_DELETE | 1 | `str` (0047F5F7) | strict |
| 301 | LOBBY_VERIFY_ACK | 1 | `(empty)` (004C99DC) | none |
| 302 | COUPLE_PAGE_SYNC_ACK | 1 | `(empty)` (004BC236) | strict |
| 303 | STAGE_EQUIP_REFRESH_ACK | 3 | `u8` (004BB107, 0055195E)<br>`(empty)` (005382EA) | none |
| 304 | COUPLE_PROPOSE | 1 | `u8 str str` (005BA82D) | strict |
| 305 | COUPLE_PROPOSAL_REPLY | 1 | `u8 u8` (005B9FD6) | min-guard |
| 306 | COUPLE_DIVORCE | 1 | `u8` (005BA899) | strict |
| 307 | GACHAPON_SPIN | 1 | `u32` (005C3330) | strict |
| 308 | CLOSE_GACHAPON_OR_BASKET_UI | 2 | `(empty)` (005BF559, 005C2A43) | none |
| 309 | SHOP_BUY_ITEM_WITH_PASSWORD | 1 | `台版不可達（韓國遮罩 sub_5CDBD9(1) 門控）；布局未逐欄核對` (0058EAEF) | strict |
| 310 | SHOP_SLOT_CONFIRM | 1 | `u8` (0058EBFE) | strict |
| 311 | REQUEST_LOCAL_GUILD_AND_USER_SYNC | 1 | `(empty)` (004A4A0F) | none |
| 312 | MAGIC_BASKET_SPIN | 1 | `u8 u32 u32 u32 u32` (005C1CBD) | none |
| 313 | MAGIC_BASKET_QUERY_POOL | 1 | `(empty)` (005C0C05) | none |
| 314 | MAGIC_BASKET_QUERY_CONTENTS | 1 | `u8` (005C0C05) | none |
| 315 | MAGIC_BASKET_QUERY_ITEM | 1 | `u32 u8` (005BF4F8) | none |
| 316 | SINGLE_SERVER_ENTER_SHOP | 1 | `u8` (00529AFB) | strict |
| 317 | LEAVE_SHOP | 1 | `u8` (00529A40) | strict |
| 318 | SHOP_MODE_2_NOTIFY | 1 | `(empty)` (00529D8E) | none |
| 320 | SERVER_PING_ECHO_REPLY | 1 | `u32 str u32` (004BB408) | strict |
| 321 | USER_MARKET_ENTER | 1 | `u8 u8` (005723F6) | none |
| 322 | NEXON_CLUB_OR_COMPAT_SPEAKER | 1 | `str str` (004B0A63) | none |
| 323 | CHECK_USER_MARKET_AVAILABLE | 1 | `u8 u8` (004BAC7B) | none |
| 324 | USER_MARKET_LEAVE | 1 | `u8` (005722B3) | none |
| 325 | USER_MARKET_CATEGORY_FILTER | 1 | `u8 u8 u16 u8` (00570B4D) | none |
| 326 | USER_MARKET_BUY_OR_BID | 1 | `u32 u32` (005753E3) | none |
| 327 | USER_MARKET_CANCEL_LISTING | 1 | `u32` (0056EE29) | none |
| 328 | USER_MARKET_SEARCH | 1 | `str u16 u8` (0056EF5B) | none |
| 329 | EXCHANGE_CASH_TO_LUCCI | 1 | `u8 u32` (00573F64) | min-guard |
| 330 | USER_MARKET_CLAIM_ITEM | 1 | `u32` (00577C7E) | none |
| 332 | TELEMETRY_REPLY_332 | 1 | `u32` (004B8F3F) | none |
| 333 | TELEMETRY_REPLY_333 | 1 | `u32` (004BAE58) | none |
| 337 | GM_COMMAND | 3 | `str str` (00476AD6, 004AEE8E, 0053809C) | strict |
| 338 | CHANNEL_POST_SYNC_ACK | 1 | `(empty)` (004B94A6) | none |
