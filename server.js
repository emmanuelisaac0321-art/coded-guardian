
import { timingSafeEqual } from "node:crypto";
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

// Create a private Supabase client using Render environment variables.
function getSupabaseAdmin() {
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!url || !key) {
    return null;
  }

  return createClient(url, key, {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  });
}

// Basic service health check
app.get("/", (req, res) => {
  res.json({
    name: "CODED GUARDIAN",
    version: "1.0.0",
    status: "online",
    security: "active",
    message: "Guardian backend is running."
  });
});

// Dedicated health endpoint for Render
app.get("/health", (req, res) => {
  res.status(200).json({
    status: "healthy",
    timestamp: new Date().toISOString()
  });
});

// Secure administrator authentication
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

  if (
    a.length !== b.length ||
    !timingSafeEqual(a, b)
  ) {
    return res.status(401).json({
      error: "Unauthorized."
    });
  }

  next();
}

// Admin-only Supabase connection check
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
        console.error(
          "Supabase check failed:",
          error.code || "unknown"
        );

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
      console.error(
        "Supabase request failed:",
        error.name || "unknown"
      );

      return res.status(502).json({
        connected: false,
        error: "Supabase service could not be reached."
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
            "Authorization": `Bearer ${token}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            messaging_product: "whatsapp",
            recipient_type: "individual",
            to: recipient,
            type: "template",
            template: {
              name: "hello_world",
              language: {
                code: "en_US"
              }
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
      console.error(
        "WhatsApp request failed:",
        error.name
      );

      return res.status(502).json({
        error: "WhatsApp service could not be reached."
      });
    }
  }
);

// Safe fallback for unknown routes
app.use((req, res) => {
  res.status(404).json({
    error: "Route not found."
  });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`CODED GUARDIAN running on port ${PORT}`);
});
            
