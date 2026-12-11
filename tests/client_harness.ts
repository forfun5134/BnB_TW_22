import type { Socket } from "bun";
import { SOCKET_CONSTANTS } from "../src/protocol/cipher.ts";
import { CONNECT_OP, formatS2COp, S2C_OP } from "../src/protocol/opcodes.ts";
import { type DecodedFrame, PacketReader, PacketWriter, TcpFrameDecoder, encodeTcpFrame } from "../src/protocol/packet.ts";

interface Waiter {
  predicate: (f: DecodedFrame) => boolean;
  resolve: (f: DecodedFrame) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

/**
 * Protocol-level TCP test client that implements the decompilation-derived Connect/Base and rolling-key framing.
 * These project tests exercise generated frames; they are not captures from, or interoperability tests with, CA.exe.
 */
export class SimClient {
  private socket!: Socket<SimClient>;
  private readonly decoder: TcpFrameDecoder;
  private sendKey: number = SOCKET_CONSTANTS.INIT_KEY;
  private readonly queue: DecodedFrame[] = [];
  private readonly waiters: Waiter[] = [];
  public closed = false;

  public sockKey = 0;
  public clientIp = "";
  public greetTag = 0;

  private constructor(isConnectGreeting: boolean) {
    this.decoder = new TcpFrameDecoder({
      isServerSide: false,
      initialKey: SOCKET_CONSTANTS.INIT_KEY,
      isConnect: isConnectGreeting,
    });
  }

  static async connect(host: string, port: number, opts?: { mode?: "connect" | "base" }): Promise<SimClient> {
    const isConnect = (opts?.mode ?? "connect") === "connect";
    const client = new SimClient(isConnect);
    await new Promise<void>((resolve, reject) => {
      Bun.connect<SimClient>({
        hostname: host,
        port,
        data: client,
        socket: {
          open(sock) {
            client.socket = sock;
            resolve();
          },
          data(sock, chunk) {
            sock.data.onData(chunk);
          },
          close(sock) {
            sock.data.closed = true;
            for (const w of sock.data.waiters) {
              clearTimeout(w.timer);
              w.reject(new Error("Socket closed while waiting for packet"));
            }
            sock.data.waiters.length = 0;
          },
          error(_sock, err) {
            reject(err);
          },
        },
      }).catch(reject);
    });

    const greet = await client.waitForOpcode(CONNECT_OP.SERVER_HELLO);
    const r = new PacketReader(greet.payload, 0);
    if (isConnect) {
      expectByte(r.u8(), CONNECT_OP.SERVER_HELLO);
    } else {
      const op = r.u16();
      if (op !== S2C_OP.GUILD_ICON_HELLO_OR_STAGE_HOOK) throw new Error(`Expected Base 0 greeting opcode, got ${op}`);
    }
    const ver = r.u16();
    const minVer = r.u16();
    if (ver !== SOCKET_CONSTANTS.CLIENT_VERSION || minVer !== SOCKET_CONSTANTS.CLIENT_VERSION) {
      throw new Error(`Unexpected server version ${ver}/${minVer}`);
    }
    client.sockKey = r.u32();
    client.clientIp = r.str();
    client.greetTag = r.remaining >= 1 ? r.u8() : 0;
    client.decoder.setSeed(client.sockKey);
    // A greeting and post-greeting frame may have arrived in one TCP chunk; resume buffered decoding now.
    client.onData(new Uint8Array(0));
    return client;
  }

  static connectGuildIcon(host: string, port: number): Promise<SimClient> {
    return SimClient.connect(host, port, { mode: "base" });
  }

  static async connectShop(host: string, port: number): Promise<SimClient> {
    const client = await SimClient.connect(host, port, { mode: "base" });
    if (client.greetTag !== 11) {
      client.close();
      throw new Error(`Expected Shop Base 0 trailing tag 11 (sub_52A23C), got ${client.greetTag}`);
    }
    return client;
  }

  private onData(chunk: Uint8Array): void {
    let frames: DecodedFrame[];
    try {
      frames = this.decoder.push(chunk);
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      for (const w of this.waiters) {
        clearTimeout(w.timer);
        w.reject(error);
      }
      this.waiters.length = 0;
      return;
    }
    for (const f of frames) {
      const idx = this.waiters.findIndex((w) => w.predicate(f));
      if (idx >= 0) {
        const w = this.waiters.splice(idx, 1)[0]!;
        clearTimeout(w.timer);
        w.resolve(f);
      } else {
        this.queue.push(f);
      }
    }
  }

  send(writer: PacketWriter): void {
    const wire = encodeTcpFrame(writer.toUint8Array(), {
      degree: 2,
      seedByte: this.sockKey,
      rollingKey: this.sendKey,
      direction: "client-to-server",
      isConnect: false,
    });
    this.sendKey = (this.sendKey + SOCKET_CONSTANTS.KEY_STEP) >>> 0;
    this.socket.write(wire);
  }

  async waitForOpcode(opcode: number, timeoutMs = 4000): Promise<DecodedFrame> {
    const qIdx = this.queue.findIndex((f) => f.opcode === opcode);
    if (qIdx >= 0) {
      return this.queue.splice(qIdx, 1)[0]!;
    }
    return new Promise<DecodedFrame>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(waiter);
        if (idx >= 0) this.waiters.splice(idx, 1);
        reject(new Error(`Timed out waiting for S2C ${formatS2COp(opcode)}`));
      }, timeoutMs);
      const waiter: Waiter = {
        predicate: (f) => f.opcode === opcode,
        resolve,
        reject,
        timer,
      };
      this.waiters.push(waiter);
    });
  }

  drainQueue(): DecodedFrame[] {
    return this.queue.splice(0, this.queue.length);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    try {
      this.socket.end();
    } catch {
      // ignore
    }
  }
}

function expectByte(actual: number, expected: number): void {
  if (actual !== expected) {
    throw new Error(`Expected byte ${expected}, got ${actual}`);
  }
}
