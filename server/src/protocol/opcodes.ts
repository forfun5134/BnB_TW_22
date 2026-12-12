/**
 * Canonical protocol opcode, sub-opcode, stage, mode, status, and flag registry
 * for Crazy Arcade / 爆爆王 TW v22 (`CA.exe`).
 *
 * Every identifier and value is cross-checked against the tracked `CA.exe.c` handlers/senders
 * and `server/docs/PROTOCOL_SPEC.md`. Both `C2S_OP` and `S2C_OP` are strictly injective (1:1).
 */

// ---------------------------------------------------------------------------
// Connect-framed (deg 0, u8 opcode) & MTUDP / UDP opcodes
// ---------------------------------------------------------------------------

/** Connect-framed (P + 3 wire bytes) handshake opcodes (`sub_5D8B10` / `sub_5AC7A4`). */
export const CONNECT_OP = {
  /** Server hello (`u8 0, u16 ver, u16 minVer, u32 sockKey, deg0_str clientIp, u8 hasExt`). */
  SERVER_HELLO: 0,
} as const;
export type ConnectOp = (typeof CONNECT_OP)[keyof typeof CONNECT_OP];

/** Raw MTUDP sub-frame control tags and probe payloads (`MTUDPClient` / `CUDPPeerManBase`). */
export const MTUDP_CONTROL = {
  /** Hole-punch / slot registration control prefix for CA.exe's `[0x00, 0x00|0x01, slot]` frames (`sub_5EC195` / `sub_5EC1FF`). */
  HOLE_PUNCH_PREFIX: 0x00,
  /** Encapsulated peer relay frame prefix (`[0x01, senderSlot, ...CSendPacketUDP]`; sent by `sub_5ECA87`/`sub_5ECB1E`, received by `sub_5EC943`). `senderSlot` = low byte of `sub_43827E(...)`, unverified as a slot. */
  PEER_RELAY_PREFIX: 0x01,
  /** Server UDP keepalive ack (`[0x04]`). CA.exe origin not located (`sub_5ECA51` is a timestamp setter, not this). */
  KEEPALIVE_ACK: 0x04,
  /**
   * Login NAT probe request payload (`00 05`; destination `loginPort + 1`). Sender NOT located in CA.exe:
   * `CLoginStage::sub_567B0F` is the S2C 11 handler and only changes state (vtable +152); it does not send.
   * Its wire bytes equal the ladder probe below, so the server cannot tell them apart by content.
   */
  NAT_PROBE_REQUEST: new Uint8Array([0x00, 0x05]),
  /** Login NAT probe response payload (`00 02`, `CLoginStage::sub_565CC6` reads `u16 - 2 == 0`). */
  NAT_PROBE_RESPONSE: new Uint8Array([0x00, 0x02]),
  /**
   * Ladder/battle UDP check payload. `CCheckLadderRestrict::sub_55F708` writes it with `sub_669020` (big-endian,
   * HIBYTE first), so the client's wire bytes are `00 05`, NOT `05 00`. The reply the client accepts on the game
   * UDP port is `00 02` from the server (`sub_5B206F`, server/docs/PROJECT_AUDIT.md C.21); this constant is an echo that
   * no client consumer has been found for.
   */
  LADDER_CHECK_PROBE: new Uint8Array([0x05, 0x00]),
  /** Single keepalive ack frame payload (`[0x04]`). */
  KEEPALIVE_ACK_FRAME: new Uint8Array([0x04]),
  /** `CGameStage::sub_4ED400` match-entry sync leading `u16 BE = 1` (`sub_669020`/`sub_669030`). */
  MATCH_ENTRY_SYNC_U16_BE: 0x0001,
} as const;

/** CA.exe room/match slot blocks: a room holds 8 players (`S2C 113` writes `8 * slotBlock`). Relay slots must be `< 8`. */
export const ROOM_SLOT_COUNT = 8;

/** Unmasked (`deg = 0`) UDP opcodes (`CSendPacketUDP`, `CGameStage::sub_4ECF93`, `CNetSyncMan::sub_57A288`). */
export const UDP_OP = {
  /** Packed grid position + direction move (`u8 verifyKey, u32 bitfield, u8 seq`). */
  PLAYER_MOVE: 0,
  /** Bomb placement / immediate action (`u8 gameKey, u8 slotNib, u8 action, u16 gx, u16 gy, u8 btype, u8 power, u8 ext`). */
  PLAYER_BOMB_ACTION: 1,
  /** Secondary positional action (`sub_4E8FDD`) or NAT probe response (`u16 BE 2`). */
  PLAYER_POS_OR_NAT_PROBE: 2,
  /** High-precision floating coordinate sync (`f64 LE px, f64 LE py`, `sub_4E9554` / `sub_4ECF93`). */
  PLAYER_POS_EXACT: 3,
  /** `CNetSyncMan` synchronized NPC / object UDP update (`sub_57928D` / `sub_57A288`). */
  NET_SYNC_NPC_STATE: 4,
  /** Ladder UDP reachability check (`u16 BE 5`, wire `00 05`; `CCheckLadderRestrict::sub_55F708` via `sub_669020`). */
  LADDER_RESTRICT_PROBE: 5,
} as const;
export type UdpOp = (typeof UDP_OP)[keyof typeof UDP_OP];

// ---------------------------------------------------------------------------
// Client Stage, Room Mode & Channel Kind Enums
// ---------------------------------------------------------------------------

/** `CA.exe` `CMainWnd::sub_5AEF3F` stage identifiers (`L387881..388040`). */
export const STAGE_ID = {
  BOOT: 0,
  /** `CLoginStage` / `CLoginStageChina` */
  LOGIN: 1,
  /** `CCreditStage` */
  CREDIT: 3,
  /** `CSelectServerStage` */
  SELECT_SERVER: 10,
  /** `CLobbyStage` / `CLobbyStageGuild` */
  LOBBY: 11,
  /** `CPrepareStage` / `CPrepareStageGuild` */
  PREPARE: 12,
  /** `CGameStage` */
  GAME: 13,
  /** `CShopStageNew` */
  SHOP: 14,
  /** `CChattingStage` */
  CHATTING: 17,
  /** `CExchangeStage` */
  EXCHANGE: 18,
  /** `CPrepareStagePractice` */
  PREPARE_PRACTICE: 19,
  /** `CUserMarketStage` (disabled in TW `feat 28=0`) */
  USER_MARKET: 20,
} as const;
export type StageId = (typeof STAGE_ID)[keyof typeof STAGE_ID];

/** `CA.exe` `CGameStage` mode/component factory identifiers (`sub_4F8260`, `L221743..221828`). */
export const ROOM_MODE = {
  NORMAL: 0,
  KART: 1,
  BULA: 2,
  EVENT_2004: 3,
  RABBIT_CATCH: 4,
  SURVIVAL: 10,
  HEDGEHOG: 11,
  CAPTAIN: 12,
  TIMEBOMB: 13,
  STAGE_CLEAR: 14,
  PRACTICE: 15,
} as const;
export type RoomMode = (typeof ROOM_MODE)[keyof typeof ROOM_MODE];

/** Channel type tags carried in `channel2_??.ssd`, `S2C 7`, and `C2S 5` (`sub_5D3E91`, `sub_59DC29`). */
export const CHANNEL_TYPE = {
  LADDER_SOLO: 10,
  NORMAL: 18,
  GUILD: 77,
  EXCHANGE_MARKET: 128,
} as const;
export type ChannelType = (typeof CHANNEL_TYPE)[keyof typeof CHANNEL_TYPE];

// ---------------------------------------------------------------------------
// C2S (Client -> Server) TCP Opcodes (`Base`, deg = 2)
// ---------------------------------------------------------------------------

/** C2S TCP opcode values catalogued from static analysis; registry presence does not imply complete parsing or feature behavior. */
export const C2S_OP = {
  // --- 0..47: Boot, Auth, Channel, Account, Keepalive, GuildIcon, Shop Enter ---
  /** Boot SmartStream CRC validation (`sub_5A1E40`: dynimg, csysstr, multisvr, filterstr). */
  BOOT_RESOURCE_CRC_CHECK: 0,
  /** Account login (`sub_5D8BD8`: 1|2 encrypted credentials + HWID + pcbang). */
  LOGIN_REQUEST: 2,
  /** `CNewUserDlg` ID availability check (`sub_496AA6` / `sub_498367` -> `S2C 5`). */
  CHECK_CHAR_ID_AVAILABILITY: 3,
  /** `CNewUserDlg` TW account/character create (`sub_4985CD` -> `S2C 6`). */
  CREATE_ACCOUNT_REQUEST: 4,
  /** Select channel server (`CSelectServerStage::sub_56AF39` -> `S2C 7`). */
  SELECT_CHANNEL_SERVER: 5,
  /** Channel server entry auth (`sub_5D8879` / `sub_5D893D` / `sub_5D8A3F`). */
  ENTER_CHANNEL_AUTH: 6,
  /** Client crash/diagnostic log upload (`sub_5A885A` / `sub_5D090B`). */
  CLIENT_DIAGNOSTIC_LOG: 7,
  /** Crash minidump chunk upload (`sub_5D06FA` / `sub_5D137C`). */
  CRASH_DUMP_CHUNK_UPLOAD: 8,
  /** Post-login client checksum & channel list request (`sub_566E08` / `sub_4B94A6`). */
  CLIENT_CHECKSUM_REPORT: 9,
  /** Force-kick existing session on duplicate login (`sub_567400` `err=3`). */
  FORCE_KICK_DUPLICATE_LOGIN: 10,
  /** Web/launcher login (`sub_5D85A0`): GI= wire layout is known; no verified trusted token validator is implemented. */
  WEB_TOKEN_LOGIN: 11,
  /** Account/system telemetry ack (`sub_4C667A`). */
  ACCOUNT_DATA_ACK: 12,
  /** Exit Lobby back to SelectServer stage (`CLobbyStage::sub_4C1944`). */
  LEAVE_CHANNEL_TO_SELECT_SERVER: 13,
  /** Keepalive heartbeat ping (`sub_5AA9CC` -> `S2C 18`). */
  KEEPALIVE_PING: 14,
  /** Refresh channel online player counts (`CSelectServerStage` timer -> `S2C 12`). */
  REFRESH_CHANNEL_POPULATION: 15,
  /** Global/channel command or speaker-echo chat (`sub_4A3E36` / `sub_4AD598` -> `S2C 21`). */
  GLOBAL_OR_COMMAND_CHAT: 16,
  /** Direct whisper (`sub_4AD598`: targetNick, msg -> `S2C 23` / `S2C 24`). */
  WHISPER_CHAT: 20,
  /** Room/Exchange invite (`u16 roomIdx, u32 mySn, str targetId[, u8 type]`) or empty leave-room fallback. */
  INVITE_USER_TO_ROOM_OR_EXCHANGE: 21,
  /** In-stage chat (`CChat` / `CPrepare` / `CGame`: `u8 slotOrScope, str msg`). */
  STAGE_CHAT: 22,
  /** Guild icon `.i16` fetch over dedicated GuildIcon TCP `0x401` (`sub_59A700`). */
  FETCH_GUILD_ICON_VIA_ICON_SOCKET: 27,
  /** Guild icon `.i16` fallback fetch over primary TCP (`sub_59B5A2`). */
  FETCH_GUILD_ICON_PRIMARY: 28,
  /** Change password (`sub_46BABD`: oldPw, newPw -> `S2C 34`). */
  CHANGE_PASSWORD: 29,
  /** C2S 31 credential-packet builder (`sub_5D8494`); runtime caller/dispatch is unresolved in the analyzed CA.exe. */
  CHANNEL_REAUTH_CREDENTIALS: 31,
  /** Account / client settings sync (`L314890`). */
  CLIENT_SETTINGS_SYNC: 32,
  /** `CNewUserWithPTDlg` charId or PT-ID availability check (`sub_49A5CA` / `sub_49A7F4` -> `S2C 5`). */
  CHECK_REGISTER_ID_OR_PT_ID: 34,
  /** `CNewUserWithPTDlg` full account + character create (`sub_49AB07` -> `S2C 6`). */
  REGISTER_ACCOUNT_AND_PT_ID: 35,
  /** `CNewUserWithPTDlg` PT-ID register (`sub_49B6E4` -> `S2C 6`). */
  REGISTER_PT_ID: 36,
  /** Stage redirect / enter dedicated cash shop (`sub_529AFB` -> `S2C 48` / `S2C 261` / `S2C 99`). */
  STAGE_TRANSITION_REQUEST: 37,
  /** Dedicated shop TCP server authentication (`sub_529D8E`). */
  SHOP_SERVER_AUTH: 38,
  /** Permission table request (`CPermissionMan::sub_4A29A1` -> `S2C 50`). */
  REQUEST_PERMISSION_TABLE: 40,
  /** Quest log & step query (`CQuestWnd::sub_551AE2` -> `S2C 248`). */
  REQUEST_QUEST_DATA: 44,
  /** Password recovery query (`sub_495C32`). */
  RECOVER_PASSWORD_QUERY: 46,
  /** Check SSN / national ID (`CCheckSSNDlg::sub_493A3F` -> `S2C 62`). */
  CHECK_SSN: 47,

  // --- 64..106, 150, 261: Social, Lobby, Prepare, Exchange ---
  /** Request paginated online user list (`sub_4A48F2` -> `S2C 69`). */
  REQUEST_ONLINE_USER_LIST: 64,
  /** Save MyPage profile (`CMyPageDialog::sub_5495CD` -> `S2C 224`) or compat guild create. */
  SAVE_MY_PAGE_PROFILE: 65,
  /** Query detailed `PUserInfoResult` (`sub_465373` / `sub_4BC193` -> `S2C 70`). */
  QUERY_USER_INFO: 66,
  /** Query room detail popup (`sub_4C266D` -> `S2C 83`). */
  QUERY_ROOM_DETAIL: 67,
  /** Find user location (`sub_4AEBD7` -> `S2C 71`); this project treats it as a read-only directory query. */
  FIND_USER: 68,
  /** Query guild icon version metadata (`sub_4A0321` -> `S2C 65`). */
  QUERY_GUILD_ICON_META: 69,
  /** 1:1 exchange invite / accept / decline (`sub_4AF840` -> `S2C 73`). */
  EXCHANGE_INVITE_ACTION: 70,
  /** Exchange selection index (`sub_4A63C9`, one u8). The name is historical: C2S 71 is not a whisper toggle. */
  CHANNEL_CHAT_TOGGLE: 71,
  /** Send channel speaker / megaphone (`sub_4A3E36` -> `S2C 77`). */
  SPEAKER_MEGAPHONE_SEND: 72,
  /** Update selected local character types (`sub_4BABFF` / `sub_547280`). */
  SET_LOCAL_CHAR_TYPE: 73,
  /** Sync `"ReceivePremium"` item active status (`sub_5ED25A`: `u8 localSlot, u8 hasPremium`). */
  SET_PREMIUM_ITEM_STATUS: 74,
  /** Create room (`CNormalLobbyStrategy::sub_4CD379`, `sub_4CB60D`, `sub_4CAC9F` -> `S2C 79`). */
  CREATE_ROOM: 75,
  /** Join room (`sub_4C4D93` / `sub_4C7D37` -> `S2C 80`). */
  JOIN_ROOM: 76,
  /** Quick join room (`sub_4C83BA` -> `S2C 81`). */
  QUICK_JOIN_ROOM: 77,
  /** Leave current room back to Lobby (`sub_5AA580`). */
  LEAVE_ROOM: 78,
  /** Join room by following target player name (`sub_4C070B` -> `S2C 80`). */
  FOLLOW_USER_INTO_ROOM: 79,
  /** Request paginated friend / guild member list (`sub_4A496F` -> `S2C 66`). */
  REQUEST_FRIEND_OR_GUILD_LIST: 80,
  /** Create / enter Practice room (`CNormalLobbyStrategy::sub_4CCCE2` -> `S2C 88`, Stage 19). */
  CREATE_PRACTICE_ROOM: 81,
  /** Return from Cash Shop / UserMarket to room or lobby (`sub_536E2E` / `sub_57271B`). */
  RETURN_FROM_SHOP_OR_MARKET: 82,
  /** Post room-create ready acknowledgment (`sub_4B94A6`). */
  LOBBY_CREATE_READY_ACK: 83,
  /** Update room title, password, manner flag, and mode (`sub_4D688D` / `sub_4D696C` -> `S2C 93` + `S2C 84`). */
  UPDATE_ROOM_SETTINGS: 84,
  /** Toggle player ready flag (`sub_4B2350` / `sub_4D5B2F` -> `S2C 104`). */
  TOGGLE_READY_STATE: 86,
  /** Change room map and rule flags (`sub_4B247D` / `sub_4D1E59` -> `S2C 109` + `S2C 85`). */
  CHANGE_ROOM_MAP: 87,
  /** Select slot color & team (`sub_4B8475` / `sub_4D2A67` -> `S2C 105`). */
  SELECT_SLOT_COLOR_TEAM: 88,
  /** Select slot character (`sub_4B8065` / `sub_4D2AFD` -> `S2C 106`). */
  SELECT_SLOT_CHARACTER: 89,
  /** Open or close room slot (`sub_4B84FF` / `sub_4D2BB8` -> `S2C 107`). */
  TOGGLE_SLOT_OPEN_MASK: 90,
  /** Host kick player directly (`S2C 103`) or non-host vote-kick request (`sub_4D898A`: `u32 targetSn, u8 hasSuperChief` -> `S2C 110`/`111`). */
  KICK_ROOM_PLAYER: 91,
  /** Vote-kick ballot reply (`CAskBanPlayerDialog` / `sub_4D54B1`: `u32 targetSn, u8 agree` -> `S2C 111`). */
  VOTE_KICK_ACK: 92,
  /** Host start match request (`sub_4D5DB1` -> `S2C 112` + `S2C 113`). */
  START_MATCH_REQUEST: 93,
  /** Change room title or send `CExchangeStage` chat (`sub_4B4F83` / `sub_55AAF0`). */
  CHANGE_ROOM_TITLE_OR_EXCHANGE_CHAT: 94,
  /** In-room or exchange slot quick-equip sync (`sub_4B1A3A` / `sub_4D2716` / `sub_557C57` -> `S2C 115`). */
  ROOM_SLOT_EQUIP_SYNC: 95,
  /** Adjust Practice room AI bot difficulty (`CPrepareStagePractice::sub_4D0627` -> `S2C 108`). */
  ADJUST_PRACTICE_AI_LEVEL: 96,
  /** Team-only chat (`ChatToOurTeam`, `sub_4AD598`). */
  TEAM_CHAT: 97,
  /** Hold room slot flag while entering Shop (`sub_4B8E1D`, not a currency packet). */
  STAGE_SLOT_HOLD_FLAG: 98,
  /** In-room quick-slot accessory table sync (`sub_4B24F6` -> `S2C 121`). */
  ROOM_QUICK_ACCESSORY_SYNC: 99,
  /** `CExchangeStage` offer lock / confirm / cancel / reset / leave (`sub_558142` / `sub_55B374`). */
  EXCHANGE_STAGE_ACTION: 100,
  /** `CExchangeStage` enter / target player (`sub_55B5B0`). */
  EXCHANGE_ENTER_TARGET: 101,
  /** Persist active character preset or guild sub-page request (`sub_54467A`). */
  MY_PAGE_AVATAR_OR_GUILD_REQ: 103,
  /** `CAdminPopupDlg::sub_4BE3C5` (`u16 roomIdx, u32 roomSn, u8 action` -> `S2C 184`) or 6B legacy room preview (`S2C 85`). */
  PREVIEW_ROOM_INFO: 104,
  /** `CBadUserReportDlg` report/mute/ban (`sub_476AD6`: `str targetId, u16 actionCode [1021..1024], u8 days, str reason`). */
  REPORT_PLAYER: 105,
  /** Refresh inventory list (`sub_49DC34` -> `S2C 194`). */
  REFRESH_INVENTORY: 106,

  // --- 107..153: In-Game TCP (plus 150 Prepare sync ack) ---
  /** Place water bomb (`sub_4E8AEF` -> `S2C 138`). */
  GAME_PLACE_BOMB: 107,
  /** Move / push / throw water bomb (`sub_4E8DC1` -> `S2C 139`). */
  GAME_BOMB_MOVE_OR_PUSH: 108,
  /** Trigger water bomb explosion (`sub_4EE238` -> `S2C 137`). */
  GAME_BOMB_EXPLODE: 109,
  /** Chain explosion / tile state sync (`sub_4E8D41` -> `S2C 140`). */
  GAME_BOMB_CHAIN_SYNC: 110,
  /** Trap / bubble / item trigger (`sub_4E8BEA` -> `S2C 141`). */
  GAME_TRAP_OR_ITEM_TRIGGER: 111,
  /** Destroy block / tile (`sub_4E8C5B` -> `S2C 142`). */
  GAME_DESTROY_TILE: 112,
  /** 16-subtype player match action (`0..15` -> `S2C 144` `sub_4F267E`). */
  GAME_PLAYER_EVENT_ACTION: 113,
  /** StageClear map layout / trigger sync (`sub_50EA21`). */
  STAGE_CLEAR_MAP_SYNC: 114,
  /** Monster/NPC attack & basic state (`CGONpcAttackMon`/`CGONpcBasicMon`). */
  NPC_STATE_SYNC_115: 115,
  /** Monster/NPC action flag (`CGONpcAttackMon::sub_518C4F`). */
  NPC_ACTION_FLAG: 116,
  /** Scripted NPC / boss emote (`CScriptObject::sub_45B999`). */
  NPC_SCRIPT_EMOTE: 117,
  /** Monster spawn / hit / move AI event (`sub_4EA34D..4EA4E1`). */
  NPC_AI_EVENT: 118,
  /** Boss / ghost action sync. */
  NPC_BOSS_OR_GHOST_ACTION: 119,
  /** Throw dart (`sub_4E8CCC` -> `S2C 145`). */
  GAME_THROW_DART: 120,
  /** Kick bomb (`sub_44B89A` -> `S2C 146`). */
  GAME_KICK_BOMB: 121,
  /** In-game quick chat balloon (`sub_44E413` -> `S2C 21`). */
  GAME_CHAT_BALLOON: 122,
  /** Pop bubble with needle (`sub_44B65D` -> `S2C 154`). */
  GAME_BUBBLE_POP_NEEDLE: 123,
  /** Spawn point / ghost spawn ack (`sub_4EE3C0`). */
  GAME_SPAWN_ACK: 125,
  /** Sudden-death / monster-pop stage advance (`sub_4F3D22` -> `S2C 157`). */
  GAME_SUDDEN_DEATH_STAGE: 126,
  /** Race finish (`sub_4EA2F2` in Kart) or map load complete (compat test harness). */
  GAME_CLIENT_LOAD_COMPLETE: 127,
  /** StageClear checkpoint (`sub_44F803` / `sub_44FED9` -> `S2C 166`) or Kart lap/checkpoint (`CKartComponent` -> `S2C 164`). */
  STAGE_CLEAR_CHECKPOINT: 128,
  /** Bonus stage load complete (`sub_4F588D`). */
  SUBSTAGE_BONUS_LOAD_READY: 129,
  /** Stage change load complete (`sub_4F574C`). */
  SUBSTAGE_CHANGE_LOAD_READY: 130,
  /** Drop item batch on grid (`sub_4F1525` -> `S2C 180` assigning indices `125..249`). */
  GAME_SPAWN_DROPPED_ITEMS: 131,
  /** Batch tile-item placement (`sub_4F165D` -> `S2C 151` assigning indices `125..249`). */
  GAME_SPAWN_TILE_ITEM_BATCH: 132,
  /** `CGOTileStaticLucci` timed item/coin spawn (`sub_50CC40` -> `S2C 170`). */
  GAME_SPAWN_TIMED_TILE_ITEM: 133,
  /** Throw or transfer item on grid (`sub_4E8E54` -> `S2C 171`). */
  GAME_THROW_OR_DROP_ITEM: 134,
  /** Latency / anti-freeze checksum report (`sub_4EA8FA`). */
  GAME_LATENCY_TIMING_SYNC: 135,
  /** `CNetSyncMan` create synchronized object (`sub_578D03` -> `S2C 175`). */
  NET_SYNC_CREATE_OBJECT: 136,
  /** `CNetSyncMan` destroy synchronized object (`sub_579EE3` -> `S2C 177`). */
  NET_SYNC_DESTROY_OBJECT: 137,
  /** Batch destroy tiles (`sub_4E9C99` -> `S2C 142`). */
  GAME_BATCH_DESTROY_TILES: 138,
  /** Bula territory capture (`CBulaComponent::sub_4FAF56` -> `S2C 179`). */
  BULA_CAPTURE_TERRITORY: 139,
  /** Bula initial territory board request (`CBulaComponent::sub_4FB764` -> `S2C 178`). */
  BULA_REQUEST_BOARD_SYNC: 140,
  /** `LucciPocketGold` soul drop `[u8 itemKind, u8 gy, u8 gx]` (`sub_58585E` -> `S2C 180`) or 1B sync mismatch log. */
  GAME_ITEM_SYNC_MISMATCH: 141,
  /** Pick up grid item (`sub_4E8A8A` -> `S2C 141`). */
  GAME_PICKUP_ITEM: 142,
  /** `Item/ItemGoldFlag` pickup `[str itemName, u8 itemIdx, u8 itemKind]` (`sub_587967`) or `[u8 severity, str msg]`. */
  GAME_INTEGRITY_WARNING_LOG: 143,
  /** Survival/StageClear respawn `[u8 locally-owned roomSlot]` (`sub_506A9B` / `sub_50E5BE`); other modes use C2S 113 elimination events. */
  GAME_PLAYER_ELIMINATED: 144,
  /** Match start ready ack (`sub_4EA141` replying to `S2C 182`). */
  GAME_MATCH_START_READY_ACK: 145,
  /** Timebomb state machine action (`CTimebombComponent` -> `S2C 183`). */
  TIMEBOMB_ACTION: 146,
  /** P2P peer connected telemetry (`sub_57BEF6`). */
  P2P_DIRECT_CONNECT_ACK: 147,
  /** Client state/integrity diagnostic report (`sub_4EAB99`, reason `3` = item mismatch). */
  GAME_DIAGNOSTIC_REPORT: 148,
  /** Request server UDP relay for peer slot (`sub_57BEF6` -> `S2C 125`). */
  REQUEST_UDP_SERVER_RELAY: 149,
  /** `CPrepareStage` character-select sync ack (`sub_4D18B3` sent right after `C2S 89`; NOT start match). */
  PREPARE_CHAR_SELECT_SYNC_ACK: 150,
  /** StageClear / Arcade finish result (`sub_50E705`: `u8 localSlot, u8 stageIdx, u8 winFlag`). */
  STAGE_CLEAR_FINISH: 153,

  // --- 261..338: Lobby Ack, Shop, MyPage, Memo, Couple, Gacha, Basket, UserMarket ---
  /** Lobby enter/activity sync ack (`CLobbyStage::sub_4C99DC`). */
  LOBBY_STAGE_ENTER_ACK: 261,
  /** Shop open / page ready (`CShopStageNew::sub_536555`). */
  SHOP_OPEN_OR_TAB_READY: 269,
  /** Buy shop item (`sub_58B130` -> `S2C 199` + `S2C 198` + `S2C 194`). */
  SHOP_BUY_ITEM: 270,
  /** Delete inventory item (`sub_58013E` -> `S2C 194`). */
  INVENTORY_DELETE_ITEM: 271,
  /** Batch equip preset sync (`sub_5816F4` -> `S2C 194`). */
  EQUIP_BATCH_SYNC: 273,
  /** Equip or unequip single item (`sub_541682` / `sub_594F84` -> `S2C 194`). */
  EQUIP_OR_UNEQUIP_ITEM: 274,
  /** `CShopTextDlg` custom item text metadata (`sub_48ED44` -> `S2C 194`). */
  SET_CUSTOM_ITEM_META_TEXT: 275,
  /** Request `fxstock.ini` catalog (`sub_594353` -> `S2C 193`). */
  REQUEST_SHOP_CATALOG_FXSTOCK: 276,
  /** Refresh Cash balance (`sub_589D78` -> `S2C 198`). */
  REFRESH_CASH_BALANCE: 277,
  /** Request `stringtable.ini` (`sub_59449A` -> `S2C 200`). */
  REQUEST_STRING_TABLE: 278,
  /** Gift shop item to another character (`sub_52C5A2` / `sub_58EBFE` -> `S2C 238`). */
  SHOP_GIFT_OR_PRESENT_ITEM: 279,
  /** Redeem coupon code (`sub_492CD9` / `sub_492E5C` -> `S2C 204`). */
  REDEEM_COUPON: 280,
  /** Request `packagemap.ini` (`sub_5943FB` -> `S2C 210`). */
  REQUEST_PACKAGE_MAP: 281,
  /** Quick action acknowledgment (`sub_4DD5D3`). */
  QUICK_ACTION_ACK: 282,
  /** Resell item for Lucci (`sub_58BFE0` -> `S2C 212`). */
  INVENTORY_RESELL_ITEM: 283,
  /** Ambiguous native `CNexonClubDlg` submit / legacy whisper shim; server consumes without relaying. */
  NEXON_CLUB_OR_COMPAT_WHISPER: 284,
  /** QMark / exchange coupon spin (`sub_536DB3` / `sub_5B76C2` -> `S2C 214`). */
  QMARK_SPIN_DRAW: 285,
  /** Use box / item coupon from inventory (`sub_5B621F` -> `S2C 204` status 15 TW). */
  USE_BOX_OR_ITEM_COUPON: 286,
  /** `SaveFxItem` / cart multi-buy checkout (`sub_53809C`). */
  SHOP_CART_CHECKOUT_SAVE_FXITEM: 288,
  /** Query `CUserPageDialog` / `CMyPageDialog` profile (`sub_549904` -> `S2C 224` + `S2C 220`). */
  QUERY_USER_PAGE_PROFILE: 289,
  /** Query `CCoupleWnd` partner avatar & record (`sub_53DEEA` -> `S2C 221`). */
  QUERY_COUPLE_AVATAR_PAGE: 290,
  /** Save `CCoupleWnd` partner message (`sub_5495CD`). */
  SAVE_COUPLE_MESSAGE: 292,
  /** Query `CCoupleWnd` partner message (`sub_53DEEA` -> `S2C 222`). */
  QUERY_COUPLE_MESSAGE: 293,
  /** Lobby post-entry stats check (`sub_4C135B`). */
  LOBBY_STATS_CHECK: 294,
  /** `CShopStageNew` preset/profile sync (`sub_5364C7` / `sub_5365B3`). */
  SHOP_ENTRY_SYNC_ACK: 295,
  /** Refresh Lobby social lists (`sub_4A49D8` -> `S2C 66` + `S2C 69` + `S2C 240`). */
  REFRESH_LOBBY_SOCIAL_LISTS: 296,
  /** Send offline memo (`sub_4810F3` -> `S2C 242`). */
  MEMO_SEND: 297,
  /** Fetch memo inbox (`reqType=0`, `sub_47F58F` -> `S2C 243`) or poll unread flag (`reqType=1`, `sub_5E415C` -> `S2C 246`). */
  MEMO_LIST_INBOX: 298,
  /** Delete single selected memo (`CSmsDlg::sub_47FDCB`: `str charId, u32 memoId` -> `S2C 244`). */
  MEMO_DELETE_ONE: 299,
  /** Delete all memos (`CSmsDlg::sub_47F5F7`: `str charId` -> `S2C 245`). */
  MEMO_DELETE: 300,
  /** Lobby enter verification ack (`L181903`). */
  LOBBY_VERIFY_ACK: 301,
  /** Couple / user-page pre-query sync ack (`CStage::sub_4BC236`). */
  COUPLE_PAGE_SYNC_ACK: 302,
  /** Stage equip refresh ack (`CStage::sub_4BB107` / Shop). */
  STAGE_EQUIP_REFRESH_ACK: 303,
  /** Send couple proposal (`sub_5BA82D` -> `S2C 251` / `S2C 252`). */
  COUPLE_PROPOSE: 304,
  /** Respond to couple proposal (`sub_5B9FD6` -> `S2C 252` + `S2C 250`). */
  COUPLE_PROPOSAL_REPLY: 305,
  /** Divorce couple (`sub_5BA899` -> `S2C 254` + `S2C 250`). */
  COUPLE_DIVORCE: 306,
  /** Spin Gachapon machine (`CGachaponDlg::sub_5C3330` -> `S2C 255`). */
  GACHAPON_SPIN: 307,
  /** Close Gachapon / Magic Basket UI (`sub_5BF559`). */
  CLOSE_GACHAPON_OR_BASKET_UI: 308,
  /** Password-verified shop purchase (`sub_58B871` -> `S2C 199`). */
  SHOP_BUY_ITEM_WITH_PASSWORD: 309,
  /** Shop MyRoom slot confirm (`sub_58EBFE`). */
  SHOP_SLOT_CONFIRM: 310,
  /** Request per-local-player guild & UserSimpleInfo sync (`sub_4A4A0F` -> `S2C 256` + `S2C 65`). */
  REQUEST_LOCAL_GUILD_AND_USER_SYNC: 311,
  /** Magic Basket spin (`sub_5C1CBD` -> `S2C 257`). */
  MAGIC_BASKET_SPIN: 312,
  /** Magic Basket prize pool query (`sub_5C0C05` -> `S2C 258`). */
  MAGIC_BASKET_QUERY_POOL: 313,
  /** Magic Basket contents query (`sub_5BF4F8`: `u8 localSlot` -> `S2C 259`). */
  MAGIC_BASKET_QUERY_CONTENTS: 314,
  /** Magic Basket item query (`sub_5BF4F8`: `u32 basketId, u8 localSlot` -> `S2C 259`). */
  MAGIC_BASKET_QUERY_ITEM: 315,
  /** Single-server shop entry request (`sub_529AFB` -> `S2C 261(1)`). */
  SINGLE_SERVER_ENTER_SHOP: 316,
  /** Leave Cash Shop back to room or lobby (`sub_529A40` -> `S2C 99`). */
  LEAVE_SHOP: 317,
  /** Dedicated shop mode-2 primary TCP notification (`sub_529D8E`). */
  SHOP_MODE_2_NOTIFY: 318,
  /** Reply to server ping echo (`sub_4BB408` / `S2C 265`). */
  SERVER_PING_ECHO_REPLY: 320,
  /** UserMarket enter (`CUserMarketStage::sub_5723F6`, disabled TW). */
  USER_MARKET_ENTER: 321,
  /** Ambiguous native `CNexonClubDlg` submit / legacy speaker shim; server consumes without relaying. */
  NEXON_CLUB_OR_COMPAT_SPEAKER: 322,
  /** Check UserMarket availability (`sub_4BAC7B` -> `S2C 269`). */
  CHECK_USER_MARKET_AVAILABLE: 323,
  /** UserMarket leave (`CUserMarketStage::sub_5722B3`). */
  USER_MARKET_LEAVE: 324,
  /** UserMarket category filter (`sub_570B4D`). */
  USER_MARKET_CATEGORY_FILTER: 325,
  /** UserMarket buy / bid (`CUserMarketStage` `L332544`). */
  USER_MARKET_BUY_OR_BID: 326,
  /** UserMarket cancel listing (`CUserMarketStage` `L327446`). */
  USER_MARKET_CANCEL_LISTING: 327,
  /** UserMarket search (`sub_56EF5B`). */
  USER_MARKET_SEARCH: 328,
  /** Cash to Lucci exchange (`CA.exe.c:331586` -> `S2C 198` + `S2C 276`). */
  EXCHANGE_CASH_TO_LUCCI: 329,
  /** UserMarket claim / register (`sub_577C7E`). */
  USER_MARKET_CLAIM_ITEM: 330,
  /** Client telemetry ack (`S2C 281` -> `sub_4B8F3F`). */
  TELEMETRY_REPLY_332: 332,
  /** Client telemetry ack (`S2C 284` -> `sub_4BAE58`). */
  TELEMETRY_REPLY_333: 333,
  /** GM `/kickoff` or chat command (`L110896` / `L157801`). */
  GM_COMMAND: 337,
  /** Post-channel-sync telemetry ack (`sub_4B94A6`). */
  CHANNEL_POST_SYNC_ACK: 338,
} as const;
export type C2SOp = (typeof C2S_OP)[keyof typeof C2S_OP];

// ---------------------------------------------------------------------------
// S2C (Server -> Client) TCP Opcodes (`Base`, deg = 3, except GuildIcon hello Base 0)
// ---------------------------------------------------------------------------

/** Every S2C TCP opcode handled by `CA.exe` across `CStage` and stage subclasses. */
export const S2C_OP = {
  // --- 0..63: Boot Resources, Auth, Channel, Redirect, Chat, Account ---
  /** GuildIcon TCP `Base deg 0` server hello (`sub_5AC731`) / stage idle hook. */
  GUILD_ICON_HELLO_OR_STAGE_HOOK: 0,
  /** `multisvr.ssd` SmartStream update (`sub_5D7E8E`). */
  MULTISVR_RESOURCE_SYNC: 1,
  /** `csysstr.ssd` (`CStringMan`) SmartStream update (`sub_5D00B9`). */
  SYS_STRINGS_RESOURCE_SYNC: 2,
  /** Login result (`CLoginStage::sub_567400`: `0` OK + chars, `1..6` failures). */
  LOGIN_RESULT: 4,
  /** ID availability check result (`sub_566975`: `0` avail, `1` exists, `2` checking). */
  CHECK_ID_RESULT: 5,
  /** Account / PT-ID registration result (`sub_5690F0` / `CNewUserWithPTDlg`). */
  REGISTER_RESULT: 6,
  /** Redirect to channel server (`sub_56C0C8` / `sub_4B7B3E`). */
  CHANNEL_REDIRECT: 7,
  /** Crash dump chunk offset prompt (`sub_4B8D42`). */
  CRASH_DUMP_CHUNK_ACK: 9,
  /** `channel2_??.ssd` SmartStream update (`sub_5D42CF` -> `sub_5D3E91`). */
  CHANNEL_LIST_SYNC: 10,
  /** Login server group notice + UDP probe trigger (`sub_567B0F`). */
  LOGIN_SERVER_NOTICE: 11,
  /** Channel online population array (`sub_5D4139`). */
  CHANNEL_POPULATION_LIST: 12,
  /** Channel enter -> transition to `CLobbyStage (11)` (`sub_56A9DA` -> `sub_4B96B1`). */
  ENTER_LOBBY_STAGE: 13,
  /** Keepalive ping reply (`vtable[+200]`). */
  PING_REPLY_14: 14,
  /** Guild-only channel notice (`sub_56C786` / `sub_4C5DE7`). */
  GUILD_USER_ONLY_NOTICE: 15,
  /** Enter Cash Shop (`sub_4BB82A` -> transitions to `CShopStageNew (14)`). */
  SHOP_ENTER_INFO: 16,
  /** Force return to login / disconnect (`sub_4B96E5`). */
  FORCE_LOGOUT_OR_DISCONNECT: 17,
  /** Keepalive pong (`sub_5AA025`: `u32 timeGetTime, u32 seq`). */
  KEEPALIVE_PONG: 18,
  /** Full `CUserDynamicInfo` sync (`sub_4BA3BA` -> `sub_5ED779`). */
  CHARACTER_INFO_SYNC: 19,
  /** GuildIcon TCP endpoint list (`sub_4B9D2B`, raw net-order IP + port). */
  GUILD_ICON_SERVERS: 20,
  /** Stage chat broadcast (`sub_4B070C` / `sub_4B719E` / `sub_4F4D49`). */
  CHAT_MESSAGE: 21,
  /** Whisper / broadcast status (`sub_4BB98F`). */
  WHISPER_OR_BROADCAST_STATUS: 22,
  /** Direct whisper message (`sub_4A8727`: `"nick : msg"`). */
  WHISPER_MESSAGE: 23,
  /** Whisper failure (`sub_4AE106`: `0` -> `"NotInSameChannel"`). */
  WHISPER_ERROR: 24,
  /** Room or exchange invite popup (`sub_4C7D37`). */
  ROOM_INVITE_RECEIVED: 25,
  /** Announcement / notice banner (`sub_4AC937`). */
  ANNOUNCEMENT_BANNER: 26,
  /** Event gold / coupon flag notice (`sub_4AC9BE`). */
  EVENT_FLAG_NOTICE: 27,
  /** Chat stage popup notice (`sub_4AA81D`). */
  CHAT_POPUP_NOTICE: 28,
  /** Event reward dialog (`CEventNoticeDlg::sub_4C5EB3`). */
  EVENT_NOTICE_DIALOG: 29,
  /** Filtered / string list (`sub_4AE20E`). */
  CHAT_STRING_LIST: 31,
  /** Channel / stage error dialog (`sub_4BBAE1`). */
  CHANNEL_ERROR: 32,
  /** Guild icon `.i16` binary payload (`sub_4B8D5F` / `sub_59D0D4`). */
  GUILD_ICON_DATA: 33,
  /** Password change result (`sub_46BBB1`: `0` OK). */
  PASSWORD_CHANGE_RESULT: 34,
  /** Dedicated shop server redirect (`sub_529E8D` via `CStage::sub_4B9CED` / `CSessionStage::sub_4B71A3`). */
  SHOP_REDIRECT: 48,
  /** Direct chat-box yellow system text (`sub_4ABB7B`). */
  SYSTEM_CHAT_TEXT: 49,
  /** Permission bitmask table (`sub_4A27CB`). */
  PERMISSION_TABLE: 50,
  /** Server parameter sync (`sub_4B9D05` -> `sub_5ED3F2`). */
  SERVER_PARAM_SYNC_52: 52,
  /** `filterstr.ssd` (`CCurseFilter`) SmartStream update (`sub_5C8BE3`). */
  CURSE_FILTER_RESOURCE_SYNC: 53,
  /** PC-bang / event schedule table (`sub_4A9D9E`). */
  EVENT_SCHEDULE_TABLE: 57,
  /** Rare prize / gachapon broadcast (`sub_4A8537`: `u32 itemId, u32 poolId, str winnerNick, str extra`). */
  RARE_PRIZE_BROADCAST: 58,
  /** Login stage message box (`sub_565F02`). */
  LOGIN_ALERT_MESSAGE: 59,
  /** Dynamic config key/value list (`sub_5D9F0B`). */
  CONFIG_KV_SYNC: 60,
  /** Password recovery query result (`CLoginStage::sub_567CCD`). */
  PASSWORD_RECOVERY_RESULT: 61,
  /** Check SSN verification result (`sub_494079`: `0` OK). */
  SSN_CHECK_RESULT: 62,
  /** Default item / catalog table (`sub_4B9654` -> `sub_598BEC`). */
  DEFAULT_ITEM_TABLE: 63,

  // --- 65..124: Social Lists, Lobby, Prepare, Exchange ---
  /** Guild icon version metadata (`sub_4B976C` -> `sub_49F066`). */
  GUILD_ICON_META: 65,
  /** Paginated friend / guild list (`sub_4A51B5`, up to 11 `UserSimpleInfo`). */
  FRIEND_OR_GUILD_USER_LIST: 66,
  /** Cancel or reject room entry (`sub_4C192A`). */
  ROOM_ENTER_CANCEL: 67,
  /** Paginated all online users list (`sub_4A5114`, up to 11 `UserSimpleInfo`). */
  ONLINE_USER_LIST: 69,
  /** `PUserInfoResult` typed user profile (`sub_4368BF`, LE raw ints). */
  USER_INFO_RESULT: 70,
  /** Find user result (`sub_4ACB63`). */
  FIND_USER_RESULT: 71,
  /** Player interaction invite dispatch (`vtable[+320]`). */
  INTERACTION_INVITE_DISPATCH: 72,
  /** 1:1 exchange invite / reply / start (`sub_4AF840`). */
  EXCHANGE_INVITE_EVENT: 73,
  /** Trigger `CUser` + checksum refresh (`sub_4B94A6`). */
  USER_REFRESH_TRIGGER: 75,
  /** Channel SSD version check (`sub_4B945F`). */
  CHANNEL_VERSION_CHECK: 76,
  /** Channel speaker / megaphone banner (`sub_4A9245`). */
  SPEAKER_BANNER: 77,
  /** Character / guild preset entries (`sub_4B990D` -> `sub_5935DC`). */
  PRESET_NAME_LIST: 78,
  /** Create room result (`sub_4C3F09` -> `sub_4CCE53`). */
  CREATE_ROOM_RESULT: 79,
  /** Join room result (`sub_4C77C2` -> `sub_4CCBF9`). */
  JOIN_ROOM_RESULT: 80,
  /** Quick join result (`sub_4C4635` -> `sub_4CCBF9`). */
  QUICK_JOIN_RESULT: 81,
  /** Lobby add room (`sub_4C1E57` -> `RoomInfo`). */
  LOBBY_ROOM_ADDED: 82,
  /** Lobby room detail popup (`sub_4C3DEB`). */
  LOBBY_ROOM_DETAIL: 83,
  /** Lobby replace room (`sub_4C1E90` -> `RoomInfoLite`). */
  LOBBY_ROOM_UPDATED: 84,
  /** Lobby room incremental delta (`sub_4C3ED0` -> `RoomDelta`). */
  LOBBY_ROOM_DELTA: 85,
  /** Lobby remove room (`sub_4C2722`). */
  LOBBY_ROOM_REMOVED: 86,
  /** Guild battle team score update (`CPrepareStageGuild::sub_4CF9D8`). */
  GUILD_TEAM_SCORES: 87,
  /** Practice room create result (`sub_4C4B28` -> `Stage 19`). */
  PRACTICE_ROOM_RESULT: 88,
  /** Generic status + value (`sub_4B992F`). */
  STATUS_VALUE_89: 89,
  /** Room title, password, manner & mode changed (`CPrepareStage::sub_4DA6E0` -> `sub_4D6BC2`). */
  ROOM_INFO_CHANGED: 93,
  /** Stage transition redirect (`sub_4B9D81` / `sub_536E2E`: `u16 stageId`). */
  STAGE_REDIRECT: 99,
  /** Player join slot (`CSetPlayerPacket` + optional `CSlotAccessoryPacket`). */
  ROOM_SLOT_JOIN: 102,
  /** Player leave slot (`sub_4B789B`) or Shop character sync (`sub_53660B`). */
  ROOM_SLOT_LEAVE_OR_SHOP_SYNC: 103,
  /** Slot `SlotAvatar3B` status/ready/host/AI sync (`sub_4D9D08` / `sub_4D0980` / `sub_4EAA5E`). */
  ROOM_SLOT_AVATAR: 104,
  /** Slot color & team update (`sub_4D4434`). */
  ROOM_SLOT_COLOR_TEAM: 105,
  /** Slot character update (`sub_4D35DA`). */
  ROOM_SLOT_CHARACTER: 106,
  /** Slot open/close mask (`sub_4D2888` / `sub_4D0B76`). */
  ROOM_SLOT_OPEN_MASK: 107,
  /** Practice room AI bot level update (`sub_4D05C1`). */
  PRACTICE_AI_LEVEL: 108,
  /** Room map & rule flags change (`sub_4D27E4`). */
  ROOM_MAP_CHANGE: 109,
  /** Vote-kick prompt (`sub_4D54B1`: `"BanAgree"`). */
  ROOM_VOTE_KICK_PROMPT: 110,
  /** Vote-kick status & outcome notice (`sub_4DCA51`: `0=SendBanMsg, 1=ProcessBanMsg, 2=BanUser, 3=CannotBan, 5=BanReflect`). */
  ROOM_VOTE_KICK_STATUS: 111,
  /** Match start countdown / error check (`sub_4D9F26`). */
  ROOM_START_STATUS: 112,
  /** Start match -> transition to `CGameStage (13)` (`sub_4D9F8A`). */
  GAME_START_MATCH: 113,
  /** Room title change (`sub_4D56AA`). */
  ROOM_TITLE_CHANGE: 114,
  /** In-room / exchange quick-slot equip sync (`sub_4D2190` 7B vs `sub_557A68` 6B). */
  ROOM_SLOT_EQUIP_SYNC: 115,
  /** Host idle/odd-slot ban warning (`sub_4D573D`: `0..4`) / Shop warn (`sub_538951`). */
  ROOM_BAN_CHIEF_OR_START_WARN: 116,
  /** Kicked as idle chief (`sub_4D620D`: `"BanCauseNoChief"`). */
  ROOM_BAN_CAUSE_NO_CHIEF: 117,
  /** Ladder queue wait (`sub_4D62E7`: `"LadderWait"`). */
  LADDER_WAIT: 118,
  /** Ladder queue cancel (`sub_4D639F`: `"LadderCancel"`). */
  LADDER_CANCEL: 119,
  /** Chat stage slot notice (`sub_4AC937`). */
  CHAT_SLOT_NOTICE: 120,
  /** In-room quick-slot accessory table (`sub_4B4780`). */
  ROOM_QUICK_ACCESSORY_LIST: 121,
  /** Admin / system broadcast (`sub_4BB3AE`). */
  ADMIN_BROADCAST: 122,
  /** Stage slot flag table (`sub_4B956B`). */
  STAGE_SLOT_FLAGS: 123,
  /** Match start restriction / error (`sub_4D645F`: `0..4`). */
  ROOM_START_RESTRICTION: 124,

  // --- 125..191: Exchange Stage, In-Game TCP, Mode Components, NetSync ---
  /** Enable server UDP relay for peer slot (`CGameStage` `L220180`). */
  GAME_ENABLE_UDP_RELAY_PEER: 125,
  /** `CExchangeStage` UI state machine (`sub_558918`: `0..5, 7`). */
  EXCHANGE_UI_STATE: 126,
  /** `CExchangeStage` action/event (`sub_559DCC`: `1..18`). */
  EXCHANGE_EVENT: 127,
  /** `CExchangeStage` partner offer container (`sub_5578FF`). */
  EXCHANGE_OFFER_CONTAINER: 128,
  /** `CExchangeStage` equip/avatar list (`sub_558xxx`). */
  EXCHANGE_EQUIP_LIST: 129,
  /** `CEvent2004Component` text banner (`sub_4FF169`). */
  EVENT_2004_NOTICE: 131,
  /** `CSessionStage` slot byte pairs (`sub_4B722D`). */
  SESSION_SLOT_PAIRS: 133,
  /** `CSessionStage` state byte (`L165454`). */
  SESSION_STATE_134: 134,
  /** Game init: map seed, round/sudden-death timers, relay & 10 P2P slot endpoints (`sub_4F2065`). */
  GAME_INIT_SYNC: 135,
  /** Slot UDP / map load ready ack (`sub_4EA206`). */
  GAME_SLOT_LOAD_READY: 136,
  /** Match load complete / bomb explode batch (`sub_4EC8CB`). */
  GAME_BOMB_EXPLODE_OR_LOAD_DONE: 137,
  /** Place water bomb (`sub_4EC331`). */
  GAME_BOMB_PLACE: 138,
  /** Move / push / slide water bomb (`sub_4EC6AE`). */
  GAME_BOMB_MOVE: 139,
  /** Bomb chain / tile state (`sub_4EC806`). */
  GAME_BOMB_CHAIN: 140,
  /** Item pickup / trap sync (`sub_4ECAAA`). */
  GAME_ITEM_PICKUP: 141,
  /** Tile destroyed (`sub_4EB01C`). */
  GAME_TILE_DESTROY: 142,
  /** 16-subtype player event broadcast (`sub_4F267E`, e.g. `4` = eliminate). */
  GAME_PLAYER_EVENT: 144,
  /** Throw dart (`sub_4EA9CC`). */
  GAME_THROW_DART: 145,
  /** Kick bomb (`sub_4EEB75`). */
  GAME_KICK_BOMB: 146,
  /** Match end & `CGOGameResult` scoreboard (`sub_4F2F8B` / `sub_455957`). */
  GAME_MATCH_END_RESULT: 148,
  /** Player disconnected / exited match (`sub_4EB0BB`). */
  GAME_PLAYER_DISCONNECTED: 149,
  /** `CStageClearComponent` prompt triggering `C2S 114`. */
  STAGE_CLEAR_MAP_PROMPT: 150,
  /** Dynamic batch tile-item spawn (`sub_4F24A6`, registers item indices `125..249`). */
  GAME_ITEM_BATCH_SPAWN: 151,
  /** `CSurvivalComponent` alert/sync (`152`). */
  SURVIVAL_ALERT: 152,
  /** Match end -> return to Prepare (`0` -> Stage `12`) or Practice (`3` -> Stage `19`) (`sub_4F2D1A`). */
  GAME_RETURN_TO_ROOM: 153,
  /** Bubble pop / needle (`sub_4ECD11`). */
  GAME_BUBBLE_POP_NEEDLE: 154,
  /** `CRabbitCatchComponent` 5x `u16` scores. */
  RABBIT_CATCH_SCORES: 155,
  /** Slot signed status flag (`sub_4ECDDB`). */
  GAME_SLOT_SIGNED_STATUS: 156,
  /** Monster bubble pop / sudden-death stage (`sub_4ECEF0`). */
  GAME_SUDDEN_DEATH_STAGE: 157,
  /** Ghost rebirth slot (`sub_4F13F5` `RebirthToGhost`). */
  GAME_REBIRTH_TO_GHOST: 158,
  /** `CSurvivalComponent` respawn sync (`sub_50676D`: `u8 slot, u8 spawnSpot, u32 deadElapsedMs`). */
  SURVIVAL_SCORE: 159,
  /** `CStageClearComponent` stage state `160`. */
  STAGE_CLEAR_STATE_160: 160,
  /** `CStageClearComponent` stage state `161`. */
  STAGE_CLEAR_STATE_161: 161,
  /** Kart rank/lap & HurryUp sync (`sub_4EE5E6`: `u8 globalState, 8 * [u8 rank, u8 completedLaps]`). */
  GAME_SYNC_164: 164,
  /** Room slot quick-item change (`CPrepareStage::sub_4D2C53`) / Game sync (`sub_4EAC12`). */
  ROOM_QUICK_ITEM_OR_GAME_SYNC: 165,
  /** Sub-stage / bonus stage load trigger (`sub_4F59E4`). */
  GAME_SUBSTAGE_LOAD: 166,
  /** Game tick slot list (`sub_4EE4DF`). */
  GAME_TICK_SLOTS: 167,
  /** Freeze / latency mismatch warning (`sub_4F4461`). */
  GAME_LATENCY_FREEZE_WARN: 168,
  /** Game batch state `169` (`sub_4F65C3`). */
  GAME_BATCH_STATE_169: 169,
  /** Timed / Lucci block item spawn (`sub_4EAA9C`). */
  GAME_TIMED_ITEM_SPAWN: 170,
  /** Item throw / transfer (`sub_4EC561`). */
  GAME_ITEM_THROW_TRANSFER: 171,
  /** RLE grid/tile update (`sub_4EE764`). */
  GAME_RLE_TILE_UPDATE: 173,
  /** Game word value `174` (`sub_4EA592`). */
  GAME_WORD_VALUE_174: 174,
  /** `CNetSyncMan` create synchronized object (`sub_57AF53`). */
  NET_SYNC_OBJECT_CREATE: 175,
  /** `CNetSyncMan` change synchronized object owner (`sub_57B430`). */
  NET_SYNC_OBJECT_OWNER: 176,
  /** `CNetSyncMan` destroy synchronized object (`sub_57A653`). */
  NET_SYNC_OBJECT_DESTROY: 177,
  /** `CBulaComponent` territory board init (`sub_4F88AD`). */
  BULA_TERRITORY_INIT: 178,
  /** `CBulaComponent` territory capture + drops (`sub_4F93D6`). */
  BULA_TERRITORY_CAPTURE: 179,
  /** Spawn new grid item + register index `125..249` (`sub_4EAC86`). */
  GAME_SPAWN_NEW_ITEM: 180,
  /** Spawn existing tile item (`sub_4EEC85`). */
  GAME_SPAWN_EXISTING_ITEM: 181,
  /** Game start ready prompt (`sub_4EA141` -> triggers `C2S 145`). */
  GAME_START_READY_PROMPT: 182,
  /** `PTimebombServer` / `CTimebombComponent` typed state (`sub_4379BA`, LE `u32`). */
  TIMEBOMB_STATE: 183,
  /** Admin room control (`CPrepareStage::sub_4D6E1B`) / Game state (`sub_4F1D1B`). */
  ADMIN_CONTROL_OR_GAME_STATE: 184,
  /** Event / quest notification popup (`sub_4BC508`). */
  EVENT_QUEST_POPUP: 185,
  /** Generic `u32, u32` (`sub_4B93FD`). */
  STAGE_PAIR_186: 186,
  /** Session slot highlight (`sub_4B72A9`). */
  SESSION_SLOT_187: 187,
  /** Nested slot/item stat table (`sub_4B9DAB` -> `sub_5953FE`). */
  ITEM_STAT_TABLE: 188,
  /** `fxdynimginfo.ssd` SmartStream update (`sub_49E093`). */
  DYN_IMG_RESOURCE_SYNC: 189,
  /** BadNetwork alert (`sub_4F054D`). */
  GAME_BAD_NETWORK_WARN: 190,
  /** Mute / report slot ack (`sub_4AD3CA` / `sub_4F0621`). */
  MUTE_OR_REPORT_SLOT_ACK: 191,

  // --- 193..289: Shop, Inventory, MyPage, Memo, Quest, Couple, Gacha, Basket, Market ---
  /** `fxstock.ini` SmartStream catalog (`sub_4B95B0` -> `sub_593FF6`). */
  SHOP_CATALOG_FXSTOCK: 193,
  /** Full per-player inventory sync (`sub_4B963E` -> `sub_595272` -> `sub_594ECF`). */
  INVENTORY_SYNC: 194,
  /** Character/equip lookup table (`sub_4B9649` -> `sub_597040`). */
  CHAR_EQUIP_LOOKUP_TABLE: 196,
  /** Item template table alias (`sub_4B9654`). */
  ITEM_TEMPLATE_TABLE_197: 197,
  /** Cash balance update (`sub_53885C` / `sub_546BE3` -> `sub_5ED358`). */
  CASH_BALANCE_UPDATE: 198,
  /** Shop purchase / period / equip result (`sub_5382EA` / `sub_5493D8` -> `sub_58EBFE`). */
  SHOP_BUY_RESULT: 199,
  /** `stringtable.ini` SmartStream override (`sub_4B95F7` -> `sub_594136`). */
  STRING_TABLE_SYNC: 200,
  /** Shop popup dialog (`sub_58C8EA`). */
  SHOP_POPUP_NOTICE: 201,
  /** Shop/MyPage status byte (`sub_549E03`). */
  SHOP_MY_PAGE_STATUS: 202,
  /** Incremental inventory delta notification (`sub_4B965F` -> `sub_5954D2`). */
  INVENTORY_INCREMENTAL_DELTA: 203,
  /** Coupon / box item grant result (`sub_53A6F1` & TW `sub_538B12`). */
  COUPON_OR_BOX_RESULT: 204,
  /** Dynamic map script SmartStream update (`CStage::sub_4BDBF5` -> `sub_4E0131`: `fxdynmapinfo.ssd`). */
  DYNMAP_INFO_SYNC: 205,
  /** StageClear / monster script SmartStream (`sub_5180A6`). */
  STAGE_CLEAR_SCRIPT_SYNC: 206,
  /** Channel / mode metadata (`sub_4BCABF`). */
  CHANNEL_MODE_INFO: 207,
  /** `packagemap.ini` SmartStream update (`sub_4B966A` -> `sub_59426D`). */
  PACKAGE_MAP_SYNC: 210,
  /** Live cross-stage Lucci delta + stock sync (`sub_4B987B` -> `sub_55D805`). */
  LUCCI_DELTA_SYNC: 211,
  /** Inventory item resell result (`sub_546D3F`). */
  INVENTORY_RESELL_RESULT: 212,
  /** Slot status string notice (`sub_4BC337`). */
  SLOT_TEXT_NOTICE: 213,
  /** QMark / exchange coupon spin result (`sub_5396F0`). */
  QMARK_SPIN_RESULT: 214,
  /** Remove item SN from pending shop cart (`sub_53C550` -> `sub_58225F`). */
  SHOP_REMOVE_CART_ITEM: 215,
  /** `CUserPageDialog` target avatar appearance (`sub_544049` -> `sub_49D0A6`). */
  USER_PAGE_AVATAR: 220,
  /** `CCoupleWnd` partner avatar & W/L record (`sub_53E0E5`). */
  COUPLE_PARTNER_AVATAR: 221,
  /** `CCoupleWnd` partner couple message (`sub_53EC90`). */
  COUPLE_PARTNER_MESSAGE: 222,
  /** `CMyPageDialog` profile save/query result (`sub_546C6B`). */
  MY_PAGE_PROFILE_RESULT: 224,
  /** Channel chat announcement `226..230`. */
  CHAT_NOTICE_226: 226,
  CHAT_NOTICE_227: 227,
  CHAT_NOTICE_228: 228,
  CHAT_NOTICE_229: 229,
  CHAT_NOTICE_230: 230,
  /** Room password changed ack (`CPrepareStage::sub_4D3FD6`). */
  ROOM_PASSWORD_CHANGED: 231,
  /** Generic `u32, u32` (`sub_4B9423`). */
  STAGE_PAIR_232: 232,
  /** Chat status string (`sub_4A8CBB`). */
  CHAT_STATUS_233: 233,
  /** Chat user status (`sub_4A84B5`: `str charId, u32 val`). */
  CHAT_USER_STATUS_234: 234,
  /** Server param sync (`sub_4B9D05`). */
  SERVER_PARAM_SYNC_235: 235,
  /** 4x `u16` entry table (`sub_4BA3ED`). */
  STAGE_QUAD_TABLE_237: 237,
  /** Shop gift / present result (`sub_537B1C` -> `sub_58EBFE`). */
  SHOP_PRESENT_RESULT: 238,
  /** Clear / exit Lobby room list (`sub_4C12AD`). */
  LOBBY_CLEAR_LIST: 239,
  /** Top-3 online user banner (`sub_4A522B`). */
  LOBBY_TOP_USERS: 240,
  /** Ladder tier change / rank notice (`sub_4C5FB4`). */
  LADDER_RANK_NOTICE: 241,
  /** Memo send/action ack (`sub_4838E8`: `10..17`). */
  MEMO_ACTION_ACK: 242,
  /** Memo inbox list (`sub_484465`). */
  MEMO_INBOX_LIST: 243,
  /** Memo single-delete ack (`sub_47F653`: `u8 ok`, triggers `C2S 298` inbox refresh). */
  MEMO_NOTIFY_244: 244,
  /** Memo delete-all ack (`sub_47F66A`: `u8 ok`, triggers `C2S 298` inbox refresh). */
  MEMO_NOTIFY_245: 245,
  /** Chat/memo badge flag (`sub_5E369D`). */
  MESSENGER_FLAG_246: 246,
  /** Quest log sync (`sub_4B9DB6` / `sub_5C649C`, 28B LE entries). */
  QUEST_LOG_SYNC: 248,
  /** Ignored NOP (`L159328`). */
  CHAT_NOP_249: 249,
  /** Couple state sync (`sub_5BBF91`, TW `feat 30=1`). */
  COUPLE_STATE_SYNC: 250,
  /** Couple proposal received (`sub_5BAA90`). */
  COUPLE_PROPOSAL_RECEIVED: 251,
  /** Couple proposal/action result (`sub_5BBD3E`: `1..13`). */
  COUPLE_RESULT: 252,
  /** Couple status notice (`sub_5BAE51`). */
  COUPLE_STATUS_253: 253,
  /** Couple divorce notification (`sub_5BC155`). */
  COUPLE_DIVORCE_NOTICE: 254,
  /** Gachapon spin result (`CShopStageNew::sub_53BBD8`). */
  GACHAPON_RESULT: 255,
  /** Per-local-player `UserSimpleInfo` + guild refresh (`sub_4B96F3` -> `sub_4A527F`). */
  LOCAL_USER_GUILD_SYNC: 256,
  /** Magic Basket spin result (`sub_5C23DB`). */
  MAGIC_BASKET_RESULT: 257,
  /** Magic Basket prize pool (`sub_5C261E`). */
  MAGIC_BASKET_POOL: 258,
  /** Magic Basket contents (`sub_5C0289`). */
  MAGIC_BASKET_CONTENTS: 259,
  /** Generic stage transition ack (`vtable[+300]`). */
  STAGE_TRANSITION_ACK: 260,
  /** Lobby / Single-server Shop ready sync (`sub_4C133B` / `sub_4B9E08` / `sub_4D18EA`). */
  LOBBY_OR_SHOP_READY_SYNC: 261,
  /** Global shop/MyPage list (`sub_549E03`). */
  SHOP_EXTRA_LIST_262: 262,
  /** Shop mode (`singleServerMode`) & `fxstock.ini` CRC (`CLobbyStage` `L180360`). */
  SHOP_MODE_AND_CRC: 263,
  /** Slot percentage sync (`L159332` -> `sub_5ED411`). */
  SLOT_PERCENT_264: 264,
  /** Ping echo back (`sub_4BB408`, triggers `C2S 320`). */
  SERVER_PING_ECHO: 265,
  /** `CStageClearComponent` clear prompt (`sub_50E705` -> triggers `C2S 153`). */
  STAGE_CLEAR_COMPLETE_PROMPT: 266,
  /** Notice string list (`sub_465521`). */
  NOTICE_STRING_LIST_267: 267,
  /** Triple-u32 stat list (`sub_4B9E20` -> `sub_5832DB`). */
  STAGE_TRIPLE_STAT_LIST: 268,
  /** UserMarket availability status (`sub_4BC642`: `0` = unavailable). */
  USER_MARKET_STATUS: 269,
  /** Cash to Lucci exchange result (`CUserMarketStage::sub_57388F`). */
  EXCHANGE_LUCCI_RESULT: 276,
  /** UserMarket expired listing return (`sub_4C5863`). */
  USER_MARKET_EXPIRED_NOTICE: 278,
  /** UserMarket sold listing payout (`sub_4C5AF3`). */
  USER_MARKET_SOLD_NOTICE: 279,
  /** Client telemetry report request `281` (`sub_4B8F3F` -> triggers `C2S 332`). */
  TELEMETRY_CHALLENGE_281: 281,
  /** Stage `u32` list (`sub_4BAD83`). */
  STAGE_U32_LIST_282: 282,
  /** Stage `u32` pair list (`sub_4BDA18`). */
  STAGE_U32_PAIR_LIST_283: 283,
  /** Client telemetry echo request `284` (`sub_4BAE58` -> triggers `C2S 333`). */
  TELEMETRY_CHALLENGE_284: 284,
  /** Chat prompt 286 (`L159482`, `0` bytes -> `sub_5D9F21`). */
  NEXON_CLUB_DIALOG_PROMPT: 286,
  /** `CNexonClubDlg` trigger (`L159421`, `0` bytes -> `C2S 322`). */
  CHAT_STRING_287: 287,
  /** Toggle `ItemUnlimited` (`L159455`, `0` bytes -> `sub_4A6D37`). */
  CHAT_DETAIL_288: 288,
  /** Ladder restriction status (`sub_55F830`, disabled TW `feat 32=false`). */
  LADDER_RESTRICT_STATUS: 289,
} as const;
export type S2COp = (typeof S2C_OP)[keyof typeof S2C_OP];

// ---------------------------------------------------------------------------
// Sub-Opcodes, Result Codes, Actions, Slots & Bitmasks
// ---------------------------------------------------------------------------

/** `S2C 4` (`CLoginStage::sub_567400`) login result codes & `auth_flag` bitmasks. */
export const LOGIN_RESULT = {
  OK: 0,
  NOT_REGISTERED: 1,
  /** `CA.exe` `sub_567B0F` (`v5==0`): displays `ErrLoginAlready`, shows `ReqDisconn`, and emits `C2S 10` (`FORCE_KICK_DUPLICATE_LOGIN`). */
  ALREADY_LOGGED_IN: 2,
  /** Alias for `ALREADY_LOGGED_IN` (`2`): `CA.exe` only emits `C2S 10` on code `2` (code `3` triggers `ErrLoginUnknown`). */
  REQUIRE_DISCONNECT_EXISTING: 2,
  UNKNOWN_ERROR: 3,
  BANNED_UNTIL: 4,
  CONNECTION_FORBIDDEN: 5,
} as const;

export const AUTH_FLAG_MASK = {
  NORMAL: 0x01,
  GM: 0x80,
} as const;

/** `S2C 5` (`sub_566975`) character/PT ID check result codes. */
export const CHECK_ID_RESULT = {
  AVAILABLE: 0,
  ALREADY_EXISTS: 1,
  IN_CHECKING: 2,
} as const;

/** `C2S 34` (`CNewUserWithPTDlg`) checked field index echoed back in `S2C 5`. */
export const REGISTER_CHECK_SLOT = {
  CHAR_ID: 0,
  PT_ID: 1,
} as const;

/** `S2C 6` (`sub_5690F0` / `CNewUserWithPTDlg`) account registration result codes. */
export const REGISTER_RESULT = {
  OK: 0,
  ALREADY_EXISTS: 1,
  ERROR: 2,
} as const;

/** `S2C 7` (`sub_56C0C8`) channel redirect status codes. */
export const REDIRECT_STATUS = {
  FAIL: 0,
  OK: 3,
} as const;

/** `S2C 24` (`sub_4AE106`) whisper failure codes. */
export const WHISPER_ERR = {
  NOT_IN_SAME_CHANNEL: 0,
} as const;

/** `S2C 25` (`sub_4C7D37`) room invitation type byte. */
export const ROOM_INVITE_KIND = {
  GUILD: 0,
  NORMAL: 1,
} as const;

/** `S2C 34` (`sub_46BBB1`) password change result codes. */
export const PASSWORD_CHANGE_RESULT = {
  OK: 0,
  FAIL: 1,
} as const;

/** `S2C 61` (`CLoginStage::sub_567CCD`) password recovery query result codes. */
export const PASSWORD_RECOVERY_RESULT = {
  OK: 0,
  NOT_EXIST_USER: 1,
  PW_NOT_MATCH: 2,
  FAILED: 7,
} as const;

/** `S2C 62` (`sub_494079`) SSN verification result codes. */
export const SSN_CHECK_RESULT = {
  OK: 0,
  ERROR_CHECK_SSN: 1,
} as const;

/** `S2C 71` (`CChatStage::sub_4ACB63`) user search location types & room sentinels. */
export const FIND_USER_SERVER_KIND = {
  OFFLINE: 0,
  LOGIN: 1,
  CHANNEL: 10,
  SHOP: 11,
} as const;

export const FIND_USER_ROOM_NUM = {
  IN_GAME: 0xfffe,
  IN_LOBBY: 0xffff,
} as const;

/** `C2S 70` / `S2C 73` (`CChatStage::sub_4AF840`) 1:1 exchange invite opcodes. */
export const EXCHANGE_INVITE_REQ = {
  INVITE: 0,
  ACCEPT: 1,
  DECLINE: 2,
} as const;

export const EXCHANGE_INVITE_RESP = {
  ASK_EXCHANGE: 0,
  ANSWER_YES: 1,
  ANSWER_NO: 2,
  START_EXCHANGE: 3,
  NO_AVAILABLE_SLOT: 4,
  NO_USER: 5,
  CANT_ASK: 6,
  CANT_ENTER: 7,
  BUSY: 8,
  ASK_EX_2P_USER: 9,
} as const;

/** `S2C 79` (`sub_4C3F09`) create-room result codes. */
export const CREATE_ROOM_RESULT = {
  OK: 0,
  SAME_ROOM_EXIST: 1,
  NO_EMPTY_SLOT: 2,
  CANT_CREATE_ROOM: 3,
} as const;

/** `S2C 80` (`sub_4C77C2`) join-room result codes. */
export const JOIN_ROOM_RESULT = {
  OK: 0,
  WRONG_PASSWORD: 1,
  CANT_JOIN_ROOM: 2,
  INVALID_GRADE: 3,
  INVALID_LUCCI: 4,
  INVALID_GACHAPON: 5,
  NO_TIMEBOMB_ITEM: 6,
} as const;

/** `S2C 81` (`sub_4C4635`) quick-join result codes. */
export const QUICK_JOIN_RESULT = {
  OK: 0,
  CANT_CREATE_OR_JOIN: 1,
  NO_EMPTY_SLOT: 2,
  INVALID_GRADE: 3,
  INVALID_LUCCI: 4,
  INVALID_GACHAPON: 5,
  NO_TIMEBOMB_ITEM: 6,
} as const;

/** `S2C 88` (`sub_4C4B28`) practice-room creation result codes. */
export const PRACTICE_CREATE_RESULT = {
  OK: 0,
  NO_EMPTY_SLOT: 2,
  CANT_CREATE_ROOM: 3,
  NO_TIMEBOMB_ITEM: 8,
} as const;

/** `S2C 79` / `S2C 80` / `S2C 81` special room type tags. */
export const SPECIAL_ROOM_TYPE = {
  NORMAL: 0,
  GUILD: 1,
  PRACTICE: 2,
} as const;

/** `RoomState.stateFlag` values (`RoomInfo` / `RoomDelta`). */
export const ROOM_STATE_FLAG = {
  WAITING: 0,
  PLAYING: 1,
} as const;

/** `S2C 85` (`sub_4C32E4`) room incremental delta bitmask (evaluated in wire order `01,02,04,08,20,10,40,80`). */
export const ROOM_DELTA_MASK = {
  STATE_FLAG: 0x01,
  MAP_AND_RULES: 0x02,
  CUR_PLAYERS: 0x04,
  MAX_PLAYERS: 0x08,
  TITLE: 0x10,
  MODE: 0x20,
  ITEM_MODE: 0x40,
  FULL_METADATA: 0x80,
} as const;

/** `SlotAvatar3B` `byte[0]` bit flags (`sub_4B1B8B`, `sub_5A645F`). */
export const SLOT_AVATAR_FLAG = {
  OPEN: 0x00,
  CLOSED: 0x01,
  HOST: 0x02,
  READY: 0x04,
  IN_GAME: 0x1c,
} as const;

/** `C2S 90` / `S2C 107` slot open/close bit. */
export const SLOT_MASK_CLOSED = {
  OPEN: 0,
  CLOSED: 1,
} as const;

/** `C2S 96` (`sub_4D0627`) practice AI level step direction. */
export const PRACTICE_AI_DELTA = {
  DECREASE: 0,
  INCREASE: 1,
} as const;

/** `S2C 103` (`sub_4B789B`) room slot leave / ban flags. */
export const SLOT_LEAVE_REASON = {
  LEFT: 0,
  KICKED: 1,
  VOTE_KICKED: 2,
} as const;

/** `S2C 111` (`CPrepareStage::sub_4DCA51`) vote-kick status & outcome codes. */
export const VOTE_KICK_STATUS = {
  SEND_BAN_MSG: 0,
  PROCESS_BAN_MSG: 1,
  BAN_USER: 2,
  CANNOT_BAN: 3,
  BAN_REFLECT: 5,
} as const;

/** `C2S 100` (`sub_558142` / `sub_55B374`) `CExchangeStage` actions. */
export const EXCHANGE_ACTION = {
  UNLOCK: 1,
  CANCEL_CONFIRM_OR_UNLOCK: 2,
  LOCK_OFFER: 3,
  CONFIRM_EXCHANGE: 5,
  LEAVE_6: 6,
  RESET_OFFER: 7,
  LEAVE_11: 11,
} as const;

/** `S2C 126` (`CExchangeStage::sub_558918`) UI state machine codes. */
export const EXCHANGE_UI_STATE = {
  IDLE: 0,
  READY: 1,
  TRADING: 2,
  SELF_LOCKED: 3,
  BOTH_LOCKED_CONFIRM: 4,
  WAIT_PARTNER_CONFIRM: 5,
  LOCKED_ALT: 7,
} as const;

/** `S2C 127` (`CExchangeStage::sub_559DCC`) state event codes `1..18`. */
export const EXCHANGE_EVENT = {
  EX_UNLOCKED: 1,
  UNLOCK_PLZ_INVITE: 2,
  UNLOCK_WAIT: 3,
  CONFIRM: 4,
  WAIT_TO_CONFIRM: 5,
  CANCELED: 6,
  RESET: 7,
  EXCHANGE_PRESSED: 8,
  WAIT_EXCHANGE: 9,
  COMMIT_EXCHANGE: 10,
  LEAVED: 11,
  JOINED: 12,
  RESET_ON_ERROR: 13,
  LUCCI_TAX: 14,
  EXCEEDED_LIMIT: 15,
  ALREADY_HAVE: 16,
  ILLEGAL_LUCCI: 17,
  BAG_FULL_OR_INVALID: 18,
} as const;

/** `S2C 112` (`CPrepareStage::sub_4D9F26` -> `sub_4D47D5`) start-match status codes. */
export const START_STATUS = {
  STARTING: 0,
  CANT_DECIDE_MAP: 1,
  ALL_MUST_READY: 2,
  SMALL_PLAYER_NO: 3,
  SMALL_MAP_PLAYER: 4,
  SMALL_TEAM_NO: 5,
  TEAM_DOESNT_MATCH: 6,
  PREMIUM_ONLY: 7,
  IS_NOT_LADDER_MAP: 8,
  IS_NOT_GRADE_OK: 9,
  CANT_SEL_EXT_MAP_WITHOUT_PREMIUM: 11,
  SAME_GUILD_SAME_TEAM: 12,
  IS_NOT_LUCCI_OK: 13,
  CANT_START_GAME_FOR_LOWER_LEVEL: 14,
  IS_NOT_GACHAPON_OK: 15,
  EXCEED_TEAM_NO: 16,
  EXCEED_PLAYER_NO: 17,
  DONT_HAVE_ENTER_CHANNEL_ITEM_START: 18,
} as const;

/** `S2C 116` (`CPrepareStage::sub_4D573D`) host ban/start warning codes. */
export const BAN_CHIEF_OR_START_WARN = {
  BAN_CHIEF_WARNING: 0,
  BAN_CHIEF_ODD_SLOT_WARNING: 1,
  BAN_CHIEF_NOT_START: 2,
  BAN_CHIEF_ODD_SLOT: 3,
  BAN_CHIEF_NO_PLAY: 4,
} as const;

/** `C2S 108` / `S2C 139` (`sub_4EC6AE`) bomb movement high-nibble actions. */
export const BOMB_MOVE_ACTION = {
  SLIDE_0: 0,
  SLIDE_1: 1,
  SLIDE_2: 2,
  SLIDE_3: 3,
  PUSH_OR_STOP: 4,
} as const;

/** `C2S 118` (`sub_4EA34D..4EA4E1`) NPC AI sub-opcodes. */
export const NPC_AI_ACTION = {
  BOMB_ATTACK: 1,
  HIT: 2,
  MOVE: 3,
  STATE: 4,
} as const;

/** `C2S 119` (`CGORabbit`, `CA.exe.c:261485..261675`) rabbit object sync sub-opcodes. */
export const RABBIT_CATCH_SUB_OP = {
  CATCH: 0,
  HOP: 1,
  DESPAWN: 2,
  STEER: 3,
  GOAL: 4,
} as const;

/** `S2C 166` (`CGameStage::sub_4F59E4`) StageClear sub-mode / transition codes. */
export const STAGE_CLEAR_SUB_MODE = {
  NORMAL: 0,
  BONUS: 1,
  STAGE_2: 2,
  STAGE_3: 3,
  STAGE_4: 4,
  STAGE_5: 5,
} as const;

/** Default initial lives per player in `ROOM_MODE.SURVIVAL`. */
export const SURVIVAL_DEFAULT_LIVES = 3;

/** `C2S 113` / `S2C 144` (`CGameStage::sub_4F267E`, `L216959..217137`) high-nibble event sub-opcodes. */
export const GAME_EVENT_SUB_OP = {
  BUBBLE_TRAP: 0,
  SHIELD_OR_ESCAPE: 1,
  RESCUE_TEAMMATE: 2,
  NEEDLE_GHOST: 3,
  ELIMINATE: 4,
  MULTI_ELIMINATE: 5,
  RESCUE_BUBBLE: 6,
  MOUNT_VEHICLE: 7,
  DISMOUNT_VEHICLE: 8,
  QUICKSLOT_ABILITY: 9,
  PET_OR_SUB_10: 10,
  PET_OR_SUB_11: 11,
  COUPLE_NEEDLE: 12,
  CLEAR_STATE: 13,
  EMOTE_VOICE: 14,
  RESCUE_COIN: 15,
} as const;

/** `C2S 123` / `S2C 154` (`sub_4ECD11`) needle bubble-pop kinds. */
export const BUBBLE_POP_KIND = {
  DEFAULT: 0,
} as const;

/** `C2S 148` (`sub_4EAB99`) client diagnostic / desync reason codes. */
export const GAME_DIAGNOSTIC_REASON = {
  SPAWN_MISSING: 0,
  INVALID_SLOT: 1,
  MISSING_BOMB: 2,
  ITEM_TABLE_MISMATCH: 3,
  MISSING_SLOT: 4,
  ITEM_SYNC_FAIL: 5,
  STATE_MISMATCH: 6,
  INVENTORY_DESYNC: 7,
} as const;

/** `S2C 148` (`CGameStage::sub_4F2F8B` / `CGOGameResult::sub_455957`) result slot & outcome enums. */
export const GAME_RESULT_SLOT_TYPE = {
  EMPTY: 0,
  HUMAN: 1,
  AI: 2,
} as const;

export const GAME_RESULT_OUTCOME = {
  WIN: 0,
  PERFECT: 1,
  LOSE: 2,
  DRAW: 3,
} as const;

export const GAME_RESULT_WIN_TEAM = {
  DRAW_ZERO: 0,
  MONSTER_DEFEAT: 254,
  DRAW_SENTINEL: 255,
} as const;

export const GAME_RESULT_NICE_BANNER = {
  NONE: 0,
  NICE_KILL: 1,
  NICE_WIN: 2,
  NICE_WIN_KILL: 3,
} as const;

/** `S2C 153` (`sub_4F2D1A`) match return stage type. */
export const MATCH_RETURN_TYPE = {
  PREPARE: 0,
  PREPARE_PRACTICE: 3,
} as const;

/** `C2S 146` / `S2C 183` (`CTimebombComponent` / `PTimebombServer`) sub-opcodes. */
export const TIMEBOMB_SUB_OP = {
  DETERMINING: 1,
  SET_HOLDER_2: 2,
  PASS_HOLDER: 3,
  BLAST_EXPIRED: 4,
  PASS_HOLDER_U32: 5,
  DIAGNOSTIC_LOG: 6,
} as const;

/** `C2S 37` (`sub_529AFB`) target stage values. */
export const STAGE_TRANSITION_TARGET = {
  DEDICATED_SHOP_DEFAULT: 11,
  SHOP: 14,
} as const;

/** `C2S 273` (`sub_5816F4`) multi-equip sync modes. */
export const EQUIP_SYNC_OP = {
  SAVE_SINGLE: 0,
  SAVE_AND_EXIT_1: 1,
  APPLY_PRESET: 2,
  SAVE_AND_EXIT_4: 4,
} as const;

/** `S2C 199` / `S2C 238` (`sub_58EBFE`) shop buy / gift result codes. */
export const SHOP_BUY_RESULT = {
  OK: 0,
  ERROR_BUYING: 1,
  OK_EXTENDED: 2,
  NOT_REGISTERED_USER: 3,
  DUPLICATED_OR_PRESENT: 4,
  ERROR_BUYING_5: 5,
  GIFT_LIMIT_OVER: 6,
  GIFT_UNDER_AGE: 7,
  NOT_READY: 8,
  CANT_BUY_EXCEED: 11,
  SSN_MISMATCH: 12,
  SSN_MISMATCH_2: 13,
  NEXON_PASS_MISMATCH: 14,
  ALREADY_GOT_FREE: 15,
  CANNOT_PRESENT_FOR: 16,
  CANNOT_PRESENT_FOR_LEVEL: 17,
  ADSL_LIMIT: 18,
  PRESENT_DEPENDENCE_FAIL: 19,
  QUEST_ITEM_FAIL: 20,
  COUPLE_BUY_FAIL: 21,
  OK_22: 22,
  ERROR_BUYING_23: 23,
  CHANGE_USER_TITLE_FAIL: 24,
} as const;

/** `S2C 204` (`sub_53A6F1` & TW `sub_538B12`) coupon / box item result codes. */
export const COUPON_RESULT = {
  OK_KR: 0,
  OK_TW: 1,
  USED: 2,
  OK_NEXT_OR_INVALID_TEMP: 3,
  WRONG_NO_OR_NOT_YET: 4,
  EXPIRED_TW: 5,
  WRONG_OR_CANT_USE: 6,
  INVALID_ID_TW: 7,
  CANT_USE_TW: 8,
  WRONG_NO_TW: 9,
  SN_NOT_EXIST: 10,
  INCONSISTENT_ID: 11,
  ALREADY_UPDATED: 12,
  USE_ITEM_COUPON_OK_TW: 15,
  CANT_USE_16: 16,
  NOT_REGISTERED_USER: 17,
  ERROR: 0xff,
} as const;

/** `S2C 212` (`sub_546D3F`) inventory item resell result codes. */
export const RESELL_STATUS = {
  OK: 0,
  FAIL: 1,
  CLOSE: 2,
} as const;

/** `S2C 214` (`sub_5396F0`) QMark spin outcome codes. */
export const QMARK_RESULT_STATUS = {
  FAIL: 0,
  ITEM_WON: 1,
  LUCCI_WON: 2,
} as const;

/** `S2C 242` (`sub_4838E8`) memo send/action acknowledgment codes. */
export const MEMO_ACK_CODE = {
  OK: 10,
  WRONG_ID: 11,
  CANNOT_SEND_SELF: 12,
  WRONG_LENGTH: 13,
  RECEIVER_BOX_FULL: 14,
  NOT_ENOUGH_LUCCI: 17,
} as const;

/** `C2S 305` couple proposal response values. */
export const COUPLE_REPLY_ACTION = {
  DECLINE: 0,
  ACCEPT: 1,
} as const;

/** `S2C 252` (`sub_5BBD3E`) couple proposal result codes. */
export const COUPLE_RESULT_CODE = {
  SYSTEM_CHECKING: 1,
  CANT_PROPOSE: 3,
  INVALID_ID: 4,
  CANT_PROPOSE_SELF: 5,
  NOT_SAME_CHANNEL: 6,
  ALREADY_COUPLE: 7,
  NOT_SAME_CHANNEL_8: 8,
  COUPLE_RING_NEEDED: 9,
  CANT_COUPLE_COUPLE: 10,
  DECLINED: 11,
  ACCEPTED: 12,
  SYSTEM_ERROR: 13,
} as const;

/** `S2C 276` (`CUserMarketStage::sub_57388F`) cash-to-Lucci exchange statuses. */
export const EXCHANGE_LUCCI_STATUS = {
  OK: 0,
  ERROR: 1,
} as const;

/** Inventory part slot sentinels (`sub_594ECF`, `sub_5816F4`, `toPlayerPacket`). */
export const ITEM_PART_SLOT = {
  ID_DECO_SLOT_TYPE: 5,
  MAX_EQUIP_PART_SLOT: 8,
  UNEQUIPPED: 255,
} as const;

/** `C2S 104` (`CAdminPopupDlg::sub_4BE3C5`) GM room moderation action codes. */
export const ADMIN_ROOM_ACTION = {
  BANG_POK: 0,
  TRICK: 1,
  LECHERY: 2,
  ETC: 3,
} as const;

/** `S2C 184` (`sub_4B2BF3` / `sub_4D6E1B` / `sub_4F1D1B`) `AdminControlRoom%d` result codes. */
export const ADMIN_ROOM_MSG = {
  NONE: 0,
  FRAUD_LOCK: 1,
  DISRUPTION_LOCK: 2,
  RULE_VIOLATION_KICK: 3,
} as const;

/** `C2S 105` (`CBadUserReportDlg::sub_476AD6`) `UserRestrict%d` action codes in `csysstr.ssd`. */
export const REPORT_ACTION_CODE = {
  CHAT_MUTE: 1021,
  ACCOUNT_BAN_1022: 1022,
  ACCOUNT_BAN_1023: 1023,
  ACCOUNT_BAN_1024: 1024,
} as const;

/** `S2C 124` (`CPrepareStage::sub_4D645F`) match-start restriction notice codes. */
export const ROOM_START_RESTRICTION = {
  NONE: 0,
  INVALID_ROOM_MASTER: 1,
  INVALID_GACHAPON: 2,
  INVALID_TM_ITEM: 3,
} as const;

/** Default GM profile ID referenced by `S2C 4`, `S2C 19`, and `S2C 50` (`CPermissionMan`). */
export const GM_PERMISSION_PROFILE_ID = 1;

/**
 * Client box item IDs carried by `S2C 58` (`CChatStage` `sub_4A8537`) when a rare prize is announced. They are fixed
 * protocol identifiers the client defines as itemType 19. They are not the operator-configured token IDs
 * (`BNB_GACHAPON_TOKEN_ITEM_ID`, `BNB_BASKET_TOKEN_ITEM_ID`). `3001` is also the Magic Basket key coin (`S2C 257`).
 */
export const GACHAPON_BOX_ITEM_ID = 3001;
export const BASKET_BOX_ITEM_ID = 3002;

/** Dynamic in-match grid item indices (`sub_4EAC86` / `sub_4F24A6`): `[START, END)`, with 250 reserved. */
export const DYNAMIC_ITEM_INDEX = {
  START: 125,
  END: 250,
  SENTINEL_UNSET: 250,
} as const;

// ---------------------------------------------------------------------------
// Reverse Lookup Maps & Formatting Helpers
// ---------------------------------------------------------------------------

function invertNumericEnum<T extends Record<string, number>>(obj: T): ReadonlyMap<number, keyof T & string> {
  const map = new Map<number, keyof T & string>();
  for (const [k, v] of Object.entries(obj)) {
    map.set(v, k as keyof T & string);
  }
  return map;
}

export const C2S_OP_NAME = invertNumericEnum(C2S_OP);
export const S2C_OP_NAME = invertNumericEnum(S2C_OP);
export const UDP_OP_NAME = invertNumericEnum(UDP_OP);
export const STAGE_ID_NAME = invertNumericEnum(STAGE_ID);
export const ROOM_MODE_NAME = invertNumericEnum(ROOM_MODE);

export function formatC2SOp(op: number): string {
  const name = C2S_OP_NAME.get(op);
  return name ? `${name}(${op})` : `UNKNOWN(${op})`;
}

export function formatS2COp(op: number): string {
  const name = S2C_OP_NAME.get(op);
  return name ? `${name}(${op})` : `UNKNOWN(${op})`;
}
