
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  randomInt,
  randomUUID,
  timingSafeEqual
} from "node:crypto";

import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { createClient } from "@supabase/supabase-js";
import makeWASocket, {
  Browsers,
  BufferJSON,
  DisconnectReason,
  initAuthCreds,
  proto
} from "@whiskeysockets/baileys";
import "dotenv/config";

const app = express();
const PORT = process.env.PORT || 10000;
const WA_SESSION_ID = "main";

app.disable("x-powered-by");
app.use(helmet());
app.use(express.json({ limit: "10kb" }));

app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: "draft-8",
  legacyHeaders: false
}));

let supabaseAdmin;
let waSocket = null;
let waAuthState = null;
let waStatus = "not_paired";
let waLastError = null;
let connectionPromise = null;
let reconnectTimer = null;
let saveQueue = Promise.resolve();
let latestQr = null;

const repliedToChats = new Set();

function getSupabaseAdmin() {
  if (supabaseAdmin) return supabaseAdmin;

  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!url || !key) return null;

  supabaseAdmin = createClient(url, key, {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  });

  return supabaseAdmin;
}

function getEncryptionKey() {
  const value = process.env.WA_SESSION_ENCRYPTION_KEY || "";

  if (!/^[a-f0-9]{64}$/i.test(value)) {
    throw new Error("Invalid WhatsApp encryption key.");
  }

  return Buffer.from(value, "hex");
}

function encryptSession(plainText) {
  const iv = randomBytes(12);

  const cipher = createCipheriv(
    "aes-256-gcm",
    getEncryptionKey(),
    iv
  );

  const encrypted = Buffer.concat([
    cipher.update(plainText, "utf8"),
    cipher.final()
  ]);

  return JSON.stringify({
    version: 1,
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: encrypted.toString("base64")
  });
}

function decryptSession(encryptedValue) {
  const payload = JSON.parse(encryptedValue);

  if (
    payload.version !== 1 ||
    typeof payload.iv !== "string" ||
    typeof payload.tag !== "string" ||
    typeof payload.data !== "string"
  ) {
    throw new Error("Invalid stored session format.");
  }

  const decipher = createDecipheriv(
    "aes-256-gcm",
    getEncryptionKey(),
    Buffer.from(payload.iv, "base64")
  );

  decipher.setAuthTag(Buffer.from(payload.tag, "base64"));

  return Buffer.concat([
    decipher.update(Buffer.from(payload.data, "base64")),
    decipher.final()
  ]).toString("utf8");
}

function authenticateAdmin(req, res, next) {
  const expected = process.env.GUARDIAN_ADMIN_TOKEN;
  const authorization = req.headers.authorization || "";

  if (!expected || expected.length < 32) {
    return res.status(503).json({
      error: "Admin authentication is not configured."
    });
  }

  const supplied = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : "";

  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return res.status(401).json({ error: "Unauthorized." });
  }

  next();
}

function hashCode(code) {
  return createHash("sha256").update(code).digest("hex");
}

function isUuid(value) {
  return typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

// Load encrypted WhatsApp session from Supabase.
async function loadWhatsAppAuthState() {
  const supabase = getSupabaseAdmin();

  if (!supabase) {
    throw new Error("Supabase is not configured.");
  }

  const { data, error } = await supabase
    .from("wa_auth_state")
    .select("encrypted_value")
    .eq("id", WA_SESSION_ID)
    .maybeSingle();

  if (error) {
    throw new Error("Could not read WhatsApp session.");
  }

  if (!data) {
    return {
      exists: false,
      state: {
        creds: initAuthCreds(),
        keys: {}
      }
    };
  }

  const state = JSON.parse(
  decryptSession(data.encrypted_value),
  BufferJSON.reviver
);

  if (!state.creds || !state.keys) {
    throw new Error("Stored WhatsApp session is incomplete.");
  }

  return { exists: true, state };
}

// Save encrypted WhatsApp session to Supabase.
function persistWhatsAppAuthState() {
  if (!waAuthState) return Promise.resolve();

  const supabase = getSupabaseAdmin();

  if (!supabase) {
    return Promise.reject(new Error("Supabase is not configured."));
  }

  saveQueue = saveQueue
    .catch(() => undefined)
    .then(async () => {
      const snapshot = JSON.stringify({
        creds: waAuthState.creds,
        keys: waAuthState.keys
      }, BufferJSON.replacer);

      const encryptedValue = encryptSession(snapshot);

      const { error } = await supabase
        .from("wa_auth_state")
        .upsert({
          id: WA_SESSION_ID,
          encrypted_value: encryptedValue,
          updated_at: new Date().toISOString()
        }, {
          onConflict: "id"
        });

      if (error) {
        console.error(
          "WhatsApp session save failed:",
          error.code || "database_error"
        );

        throw new Error("Could not save WhatsApp session.");
      }
    });

  return saveQueue;
}

// Supabase-backed Baileys authentication keys.
function createDatabaseAuthKeys() {
  return {
    get: async (type, ids) => {
      const category = waAuthState.keys[type] || {};
      const result = {};

      for (const id of ids) {
        if (category[id] !== undefined) {
          let value = category[id];

          if (type === "app-state-sync-key" && value) {
            value = proto.Message.AppStateSyncKeyData.fromObject(value);
          }

          result[id] = value;
        }
      }

      return result;
    },

    set: async (data) => {
      for (const [type, entries] of Object.entries(data)) {
        if (!waAuthState.keys[type]) {
          waAuthState.keys[type] = {};
        }

        for (const [id, value] of Object.entries(entries)) {
          if (value === null || value === undefined) {
            delete waAuthState.keys[type][id];
          } else {
            waAuthState.keys[type][id] = value;
          }
        }
      }

      await persistWhatsAppAuthState();
    }
  };
}

function getDisconnectStatus(error) {
  return error?.output?.statusCode ??
    error?.data?.statusCode ??
    null;
}

// Basic welcome response while public onboarding is being built.
async function handleIncomingMessages(socket, event) {
  if (event.type !== "notify") return;

  for (const message of event.messages || []) {
    const jid = message.key?.remoteJid;

    if (
      !jid ||
      message.key?.fromMe ||
      jid.endsWith("@g.us") ||
      jid === "status@broadcast"
    ) {
      continue;
    }

    const body =
      message.message?.conversation ||
      message.message?.extendedTextMessage?.text ||
      "";

    const command = body.trim().toLowerCase();

    if (
      !["hi", "hello", "hey", "start", "menu", "help"].includes(command) ||
      repliedToChats.has(jid)
    ) {
      continue;
    }

    try {
      await socket.sendMessage(jid, {
        text:
          "Welcome to CODED GUARDIAN. The WhatsApp connection is online, but public account activation is still being configured. Please contact the Guardian administrator for an invitation. Never send passwords or verification codes."
      });

      repliedToChats.add(jid);
    } catch (error) {
      console.error("Welcome reply failed:", error.name);
    }
  }
}

// Connect or restore the WhatsApp socket.
async function connectWhatsApp() {
  if (waSocket) return waSocket;
  if (connectionPromise) return connectionPromise;

  connectionPromise = (async () => {
    if (!waAuthState) {
      const loaded = await loadWhatsAppAuthState();
      waAuthState = loaded.state;
    }

    const socket = makeWASocket({
      auth: {
        creds: waAuthState.creds,
        keys: createDatabaseAuthKeys()
      },
      browser: Browsers.ubuntu("CODED GUARDIAN"),
      printQRInTerminal: false,
      syncFullHistory: false,
      markOnlineOnConnect: false,
      connectTimeoutMs: 60000,
      defaultQueryTimeoutMs: 60000
    });

    waSocket = socket;
    latestQr = null;

    waStatus = waAuthState.creds.registered
      ? "connecting"
      : "awaiting_pairing";

    waLastError = null;

    socket.ev.on("creds.update", async (update) => {
      Object.assign(waAuthState.creds, update);

      try {
        await persistWhatsAppAuthState();
      } catch {
        waLastError = "Session persistence failed.";
      }
    });

    socket.ev.on("connection.update", async (update) => {
      const { connection, lastDisconnect, qr } = update;

      if (qr) latestQr = qr;

      if (connection === "open") {
        waStatus = "connected";
        waLastError = null;
        console.log("CODED GUARDIAN WhatsApp is connected.");
        return;
      }

      if (connection === "connecting") {
        waStatus = waAuthState.creds.registered
          ? "connecting"
          : "awaiting_pairing";
      }

      if (connection === "close") {
        latestQr = null;
        const statusCode = getDisconnectStatus(
          lastDisconnect?.error
        );

        waSocket = null;

        if (statusCode === DisconnectReason.loggedOut) {
          waStatus = "logged_out";
          waLastError = "WhatsApp logged out. New pairing required.";
          waAuthState = null;

          const supabase = getSupabaseAdmin();

          if (supabase) {
            const { error } = await supabase
              .from("wa_auth_state")
              .delete()
              .eq("id", WA_SESSION_ID);

            if (error) {
              console.error(
                "Could not clear logged-out session:",
                error.code
              );
            }
          }

          return;
        }

        waStatus = "reconnecting";

        waLastError = statusCode
          ? "WhatsApp closed with status " + statusCode
          : "WhatsApp connection closed.";

        if (!reconnectTimer) {
          reconnectTimer = setTimeout(async () => {
            reconnectTimer = null;

            try {
              await connectWhatsApp();
            } catch (error) {
              waStatus = "error";
              waLastError = "WhatsApp reconnect failed.";
              console.error("Reconnect failed:", error.message);
            }
          }, 5000);
        }
      }
    });

    socket.ev.on("messages.upsert", (event) => {
      void handleIncomingMessages(socket, event);
    });

    return socket;
  })();

  try {
    return await connectionPromise;
  } finally {
    connectionPromise = null;
  }
}

// Restore an existing WhatsApp session after server restart.
async function restoreWhatsAppSession() {
  try {
    const loaded = await loadWhatsAppAuthState();

    if (!loaded.exists || !loaded.state.creds.registered) {
      waStatus = "not_paired";
      return;
    }

    waAuthState = loaded.state;
    await connectWhatsApp();

    console.log("Restoring saved WhatsApp session.");
  } catch (error) {
    waStatus = "error";
    waLastError = "Could not restore WhatsApp session.";
    console.error("Session restore failed:", error.message);
  }
}

// Main service information.
app.get("/", (req, res) => {
  res.json({
    name: "CODED GUARDIAN",
    version: "2.0.0",
    status: "online",
    message: "Guardian backend is running."
  });
});

app.get("/health", (req, res) => {
  res.json({
    status: "healthy",
    timestamp: new Date().toISOString()
  });
});

// Supabase connection test.
app.get(
  "/api/v1/admin/supabase-check",
  authenticateAdmin,
  async (req, res) => {
    const supabase = getSupabaseAdmin();

    if (!supabase) {
      return res.status(503).json({
        connected: false,
        error: "Supabase is not configured."
      });
    }

    try {
      const { error } = await supabase
        .from("pairing_invites")
        .select("id")
        .limit(1);

      if (error) {
        console.error("Supabase check failed:", error.code);

        return res.status(502).json({
          connected: false,
          error: "Supabase table access failed."
        });
      }

      return res.json({
        connected: true,
        table: "pairing_invites"
      });
    } catch {
      return res.status(502).json({
        connected: false,
        error: "Supabase could not be reached."
      });
    }
  }
);

// Admin creates Guardian invitation codes.
app.post(
  "/api/v1/admin/pairing-invites",
  authenticateAdmin,
  async (req, res) => {
    const supabase = getSupabaseAdmin();

    if (!supabase) {
      return res.status(503).json({
        error: "Supabase is not configured."
      });
    }

    const requestedOwnerId = req.body?.owner_id;

    if (
      requestedOwnerId !== undefined &&
      !isUuid(requestedOwnerId)
    ) {
      return res.status(400).json({
        error: "owner_id must be a valid UUID."
      });
    }

    const ownerId = requestedOwnerId || randomUUID();
    const code = randomInt(10000000, 100000000).toString();
    const codeHash = hashCode(code);

    const expiresAt = new Date(
      Date.now() + 10 * 60 * 1000
    ).toISOString();

    try {
      const { error } = await supabase
        .from("pairing_invites")
        .insert({
          owner_id: ownerId,
          code_hash: codeHash,
          expires_at: expiresAt
        });

      if (error) {
        console.error(
          "Invite creation failed:",
          error.code || "unknown"
        );

        return res.status(500).json({
          error: "Could not create pairing code."
        });
      }

      return res.status(201).json({
        success: true,
        pairing_code: code,
        owner_id: ownerId,
        expires_at: expiresAt,
        message: "Give this code to the user. It can be used once."
      });
    } catch (error) {
      console.error("Invite error:", error.name);

      return res.status(500).json({
        error: "Could not create pairing code."
      });
    }
  }
);

// Existing invitation redemption endpoint.
const redeemLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: {
    error: "Too many pairing attempts. Try again later."
  }
});

app.post(
  "/api/v1/pairing/redeem",
  redeemLimiter,
  async (req, res) => {
    const supabase = getSupabaseAdmin();

    if (!supabase) {
      return res.status(503).json({
        error: "Supabase is not configured."
      });
    }

    const code = req.body?.code;
    const deviceId = req.body?.device_id;

    if (
      typeof code !== "string" ||
      !/^\d{8}$/.test(code)
    ) {
      return res.status(400).json({
        error: "Enter a valid 8-digit pairing code."
      });
    }

    if (!isUuid(deviceId)) {
      return res.status(400).json({
        error: "device_id must be a valid UUID."
      });
    }

    try {
      const { data, error } = await supabase.rpc(
        "redeem_pairing_invite",
        {
          p_code_hash: hashCode(code),
          p_used_by: deviceId
        }
      );

      if (error) {
        console.error("Redemption failed:", error.code);

        return res.status(500).json({
          error: "Could not redeem pairing code."
        });
      }

      if (!data) {
        return res.status(400).json({
          error: "Pairing code is invalid, expired, used, or revoked."
        });
      }

      return res.json({
        success: true,
        owner_id: data,
        device_id: deviceId,
        message: "Device paired successfully."
      });
    } catch (error) {
      console.error("Redemption error:", error.name);

      return res.status(500).json({
        error: "Could not redeem pairing code."
      });
    }
  }
);

// Request WhatsApp linked-device pairing code.
app.post(
  "/api/v1/admin/whatsapp/pair",
  authenticateAdmin,
  async (req, res) => {
    const phoneNumber = process.env.WA_BOT_NUMBER || "";

    if (!/^\d{8,15}$/.test(phoneNumber)) {
      return res.status(503).json({
        error: "WA_BOT_NUMBER must contain international digits only."
      });
    }

    if (!process.env.WA_SESSION_ENCRYPTION_KEY) {
      return res.status(503).json({
        error: "WhatsApp encryption is not configured."
      });
    }

    try {
      if (waAuthState?.creds?.registered) {
        return res.status(409).json({
          error: "WhatsApp is already registered.",
          status: waStatus
        });
      }

      const socket = await connectWhatsApp();

if (waSocket !== socket) {
  throw new Error("WhatsApp socket closed before pairing request.");
}

const code = await new Promise((resolve, reject) => {
  let timeout;
  let requested = false;

  const onUpdate = async ({ qr }) => {
    if (!qr || requested) return;

    requested = true;
    socket.ev.off("connection.update", onUpdate);
    clearTimeout(timeout);
    latestQr = null;

    try {
      const pairingCode = await socket.requestPairingCode(
        phoneNumber
      );

      resolve(pairingCode);
    } catch (error) {
      reject(error);
    }
  };

  timeout = setTimeout(() => {
    socket.ev.off("connection.update", onUpdate);
    reject(
      new Error("Timed out waiting for WhatsApp QR readiness.")
    );
  }, 45000);

  socket.ev.on("connection.update", onUpdate);

  if (latestQr) {
    void onUpdate({ qr: latestQr });
  }
});

      await persistWhatsAppAuthState();

      return res.json({
        success: true,
        pairing_code: code,
        phone_number: phoneNumber,
        instructions:
          "Open WhatsApp Business > Settings > Linked devices > Link a device > Link with phone number instead. Enter the pairing code.",
        status: waStatus
      });
    } catch (error) {
      console.error(
        "WhatsApp pairing failed:",
        error.message
      );

      waStatus = "error";
      waLastError = "Could not request WhatsApp pairing code.";

      return res.status(502).json({
        error: "Could not request WhatsApp pairing code. Check Render logs."
      });
    }
  }
);

// Admin-only WhatsApp connection status.
app.get(
  "/api/v1/admin/whatsapp/status",
  authenticateAdmin,
  (req, res) => {
    res.json({
      status: waStatus,
      registered: Boolean(
        waAuthState?.creds?.registered
      ),
      last_error: waLastError
    });
  }
);

// Existing Meta Cloud API alert endpoint.
app.post(
  "/api/v1/alerts/test",
  authenticateAdmin,
  async (req, res) => {
    const token = process.env.WHATSAPP_ACCESS_TOKEN;
    const phoneId = process.env.WHATSAPP_PHONE_NUMBER_ID;
    const recipient = process.env.WHATSAPP_TO;
    const version = process.env.WHATSAPP_API_VERSION;

    if (!token || !phoneId || !recipient || !version) {
      return res.status(503).json({
        error: "WhatsApp Cloud API is not configured."
      });
    }

    if (!/^v\d+\.\d+$/.test(version)) {
      return res.status(503).json({
        error: "Invalid WhatsApp API version."
      });
    }

    if (!/^\d{8,15}$/.test(recipient)) {
      return res.status(503).json({
        error: "Invalid WhatsApp recipient."
      });
    }

    try {
      const response = await fetch(
        `https://graph.facebook.com/${version}/${phoneId}/messages`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            messaging_product: "whatsapp",
            recipient_type: "individual",
            to: recipient,
            type: "template",
            template: {
              name: "hello_world",
              language: { code: "en_US" }
            }
          }),
          signal: AbortSignal.timeout(15000)
        }
      );

      const data = await response.json();

      if (!response.ok) {
        return res.status(502).json({
          error: "WhatsApp message was not accepted.",
          providerStatus: response.status
        });
      }

      return res.json({
        success: true,
        message: "WhatsApp test message accepted by Meta.",
        messageId: data.messages?.[0]?.id || null
      });
    } catch (error) {
      console.error("Cloud API request failed:", error.name);

      return res.status(502).json({
        error: "WhatsApp service could not be reached."
      });
    }
  }
);

// Unknown routes.
app.use((req, res) => {
  res.status(404).json({
    error: "Route not found."
  });
});

const server = app.listen(PORT, "0.0.0.0", () => {
  console.log(
    `CODED GUARDIAN v2.0 running on port ${PORT}`
  );

  void restoreWhatsAppSession();
});

process.on("SIGTERM", () => {
  console.log("CODED GUARDIAN shutting down.");

  if (waSocket) {
    waSocket.end(undefined);
  }

  server.close(() => process.exit(0));
});
                    
