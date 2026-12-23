const PROJECT_ID = "clv-studio";
const ALLOWED_ORIGIN = "*"; // À restreindre au domaine du site lors de la mise en ligne.

const CATALOG = {
  "TikTok": {
    "Likes": [[500,238],[1000,476],[1500,714],[2000,953],[5000,2382],[10000,4765]],
    "Abonnés": [[100,320],[250,800],[500,1600],[1000,3200],[5000,16000]],
    "Vues vidéo": [[1000,42],[2000,84],[5000,210],[50000,2100],[100000,4217]],
    "Vues live": [[1000,1639]]
  },
  "Facebook": {
    "Abonnés de profil": [[1000,261],[5000,1307],[10000,2615]],
    "J'aime publication": [[500,85],[1000,170],[5000,851]],
    "Commentaires": [[20,37],[40,75]],
    "Vues publication": [[500,42],[1000,84]],
    "Membres de groupe": [[1000,291]],
    "Vues live": [[1000,1070]]
  },
  "Instagram": {
    "Abonnés": [[500,1300],[1000,2600],[5000,13400]],
    "Likes": [[1000,340],[3000,1041]],
    "Commentaires": [[10,11],[20,22]],
    "Vues": [[1000,0.98],[5000,4]]
  },
  "YouTube": {
    "Vues": [[500,619],[1000,1238]],
    "Likes": [[500,1900],[1000,3800]],
    "Abonnés": [[500,2700],[1000,5400]],
    "Commentaires personnalisés": [[30,59],[100,199]]
  },
  "Telegram": {
    "Membres": [[500,279],[1000,559],[5000,2795]],
    "Vues": [[1000,15]]
  },
  "Twitter/X": {
    "Abonnés": [[500,619],[1000,1238]],
    "Likes": [[500,1459],[1000,2919]]
  },
  "Spotify": {"Abonnés": [[500,164],[1000,328]]},
  "Twitch": {"Abonnés": [[500,912],[1000,1819]]},
  "Chaînes WhatsApp": {"Abonnés": [[500,2100],[1000,4200]]}
};

function json(data, status = 200, origin = "*") {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": origin,
      "access-control-allow-methods": "POST, OPTIONS",
      "access-control-allow-headers": "Content-Type, Authorization"
    }
  });
}

function b64urlToBytes(value) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4);
  const raw = atob(padded);
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
function decodePart(value) {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(value)));
}
function pemToBytes(pem) {
  const body = pem.replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "").replace(/\s/g, "");
  return Uint8Array.from(atob(body), c => c.charCodeAt(0));
}
function toBase64Url(bytes) {
  let binary = "";
  for (const b of new Uint8Array(bytes)) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function encodeJson(value) {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

async function verifyFirebaseToken(token) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Token Firebase invalide.");
  const header = decodePart(parts[0]);
  const payload = decodePart(parts[1]);
  if (header.alg !== "RS256" || !header.kid) throw new Error("Signature du token invalide.");

  const response = await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com");
  if (!response.ok) throw new Error("Impossible de vérifier l'identité Firebase.");
  const keys = await response.json();
  const jwk = keys.keys.find(k => k.kid === header.kid);
  if (!jwk) throw new Error("Clé de signature Firebase introuvable.");

  const publicKey = await crypto.subtle.importKey(
    "jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]
  );
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5", publicKey, b64urlToBytes(parts[2]),
    new TextEncoder().encode(parts[0] + "." + parts[1])
  );
  const now = Math.floor(Date.now() / 1000);
  if (!valid || payload.aud !== PROJECT_ID ||
      payload.iss !== `https://securetoken.google.com/${PROJECT_ID}` ||
      !payload.sub || payload.sub.length > 128 ||
      !payload.exp || payload.exp <= now ||
      !payload.iat || payload.iat > now + 60) {
    throw new Error("Session expirée ou identité Firebase invalide. Reconnectez-vous.");
  }
  return payload;
}

async function getGoogleAccessToken(env) {
  if (!env.FIREBASE_SERVICE_ACCOUNT_EMAIL || !env.FIREBASE_PRIVATE_KEY) {
    throw new Error("Configuration serveur incomplète : secrets Google manquants.");
  }
  const now = Math.floor(Date.now() / 1000);
  const unsigned = encodeJson({ alg: "RS256", typ: "JWT" }) + "." + encodeJson({
    iss: env.FIREBASE_SERVICE_ACCOUNT_EMAIL,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  });
  const key = await crypto.subtle.importKey(
    "pkcs8", pemToBytes(env.FIREBASE_PRIVATE_KEY.trim().replace(/^["']|["']$/g, "").replace(/\\+n/g, "\n")),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
  const assertion = unsigned + "." + toBase64Url(signature);
  const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });
  const tokenData = await tokenResponse.json();
  if (!tokenResponse.ok || !tokenData.access_token) {
    throw new Error("Google n'a pas autorisé l'accès sécurisé à Firestore.");
  }
  return tokenData.access_token;
}

function supplierCost(points, quantity) {
  if (quantity <= 0) return 0;
  if (points.length === 1) return points[0][1] * quantity / points[0][0];
  let a = points[0], b = points[1];
  if (quantity >= points[points.length - 1][0]) {
    a = points[points.length - 2];
    b = points[points.length - 1];
  } else if (quantity > points[0][0]) {
    for (let i = 0; i < points.length - 1; i++) {
      if (quantity >= points[i][0] && quantity <= points[i + 1][0]) {
        a = points[i]; b = points[i + 1]; break;
      }
    }
  }
  return a[1] + (quantity - a[0]) * (b[1] - a[1]) / (b[0] - a[0]);
}
function marginFor(cost) {
  if (cost < 500) return 700;
  if (cost < 1000) return 1000;
  if (cost < 1500) return 1200;
  if (cost < 5000) return 1700;
  if (cost < 20000) return 2200;
  if (cost < 30000) return 2700;
  return 3200;
}
function makeFirestoreFields(order) {
  return { fields: {
    userId: { stringValue: order.userId },
    email: { stringValue: order.email },
    platform: { stringValue: order.platform },
    service: { stringValue: order.service },
    quantity: { integerValue: String(order.quantity) },
    link: { stringValue: order.link },
    details: { stringValue: order.details },
    price: { integerValue: String(order.price) },
    currency: { stringValue: "XAF" },
    status: { stringValue: "pending_payment" },
    createdAt: { timestampValue: new Date().toISOString() }
  }};
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "*";
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": origin,
          "access-control-allow-methods": "POST, OPTIONS",
          "access-control-allow-headers": "Content-Type, Authorization"
        }
      });
    }
    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== "/orders") {
      return json({ error: "Route introuvable." }, 404, origin);
    }

    try {
      const authHeader = request.headers.get("Authorization") || "";
      if (!authHeader.startsWith("Bearer ")) return json({ error: "Connexion requise." }, 401, origin);
      const identity = await verifyFirebaseToken(authHeader.slice(7));
      const body = await request.json();

      const platform = String(body.platform || "");
      const service = String(body.service || "");
      const quantity = Number(body.quantity);
      const link = String(body.link || "").trim();
      const details = String(body.details || "").trim();

      if (!CATALOG[platform] || !CATALOG[platform][service]) {
        return json({ error: "Service non reconnu." }, 400, origin);
      }
      if (!Number.isSafeInteger(quantity) || quantity < 1 || quantity > 1000000) {
        return json({ error: "Quantité invalide." }, 400, origin);
      }
      if (!/^https?:\/\/\S+$/i.test(link) || link.length > 2000) {
        return json({ error: "Lien invalide. Ajoutez un lien http ou https." }, 400, origin);
      }
      if (details.length > 1000) return json({ error: "Informations complémentaires trop longues." }, 400, origin);

      const cost = supplierCost(CATALOG[platform][service], quantity);
      const price = Math.max(500, Math.ceil((cost + marginFor(cost)) / 50) * 50);
      const order = {
        userId: identity.sub,
        email: String(identity.email || ""),
        platform, service, quantity, link, details, price
      };

      const accessToken = await getGoogleAccessToken(env);
      const firestoreResponse = await fetch(
        `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/orders`,
        {
          method: "POST",
          headers: {
            "authorization": `Bearer ${accessToken}`,
            "content-type": "application/json"
          },
          body: JSON.stringify(makeFirestoreFields(order))
        }
      );
      const firestoreData = await firestoreResponse.json();
      if (!firestoreResponse.ok) {
        const googleMessage = firestoreData?.error?.message || "Aucun détail fourni par Google.";
        return json({
          error: "Firestore a refusé l'enregistrement.",
          googleStatus: firestoreResponse.status,
          googleMessage
        }, 500, origin);
      }
      const id = firestoreData.name.split("/").pop();
      return json({ ok: true, orderId: id, price, currency: "XAF" }, 200, origin);
    } catch (error) {
      return json({ error: error.message || "Erreur serveur." }, 400, origin);
    }
  }
};