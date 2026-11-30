
import {
  createHash,
  randomInt,
  randomUUID,
  timingSafeEqual
} from "node:crypto";

import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { createClient } from "@supabase/supabase-js";
import "dotenv/config";

const app = express();
const PORT = process.env.PORT || 10000;

app.disable("x-powered-by");
app.use(helmet());
app.use(express.json({ limit: "10kb" }));

app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: "draft-8",
  legacyHeaders: false
}));

function getSupabaseAdmin() {
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!url || !key) return null;

  return createClient(url, key, {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  });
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
    return res.status(401).json({
      error: "Unauthorized."
    });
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

// Service information
app.get("/", (req, res) => {
  res.json({
    name: "CODED GUARDIAN",
    version: "1.1.0",
    status: "online",
    message: "Guardian backend is running."
  });
});

app.get("/health", (req, res) => {
  res.status(200).json({
    status: "healthy",
    timestamp: new Date().toISOString()
  });
});

// Admin-only Supabase connection test
app.get(
  "/api/v1/admin/supabase-check",
  authenticateAdmin,
  async (req, res) => {
    const supabase = getSupabaseAdmin();

    if (!supabase) {
      return res.status(503).json({
        connected: false,
        error: "Supabase environment variables are not configured."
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
          error: "Supabase connection or table access failed."
        });
      }

      return res.json({
        connected: true,
        table: "pairing_invites",
        message: "CODED GUARDIAN can access the pairing table."
      });
    } catch (error) {
      console.error("Supabase request failed:", error.name);

      return res.status(502).json({
        connected: false,
        error: "Supabase service could not be reached."
      });
    }
  }
);

// Admin generates a pairing code.
// Code expires after 10 minutes and is stored only as a hash.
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
          "Pairing invite creation failed:",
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
      console.error("Pairing invite error:", error.name);

      return res.status(500).json({
        error: "Could not create pairing code."
      });
    }
  }
);

// Public endpoint: redeem a pairing code.
// Limit attempts to reduce code guessing.
const redeemLimiter = rateLimit({
  windowMs: 15 *  60 * 1000,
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
        console.error(
          "Pairing redemption failed:",
          error.code || "unknown"
        );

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
      console.error("Pairing redemption error:", error.name);

      return res.status(500).json({
        error: "Could not redeem pairing code."
      });
    }
  }
);

// Existing Meta WhatsApp Cloud API test alert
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
        error: "WhatsApp integration is not configured."
      });
    }

    if (!/^v\d+\.\d+$/.test(version)) {
      return res.status(503).json({
        error: "Invalid WhatsApp API version."
      });
    }

    if (!/^\d{8,15}$/.test(recipient)) {
      return res.status(503).json({
        error: "WhatsApp recipient must use international digits only."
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
        console.error("WhatsApp API rejected the request.");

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
      console.error("WhatsApp request failed:", error.name);

      return res.status(502).json({
        error: "WhatsApp service could not be reached."
      });
    }
  }
);

// Unknown route
app.use((req, res) => {
  res.status(404).json({
    error: "Route not found."
  });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`CODED GUARDIAN running on port ${PORT}`);
});
        
