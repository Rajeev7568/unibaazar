// UniBaazar: one-click approve / reject from the admin's Gmail.
// Supabase Edge Function "approve-student".
//
// Three entry points:
//  1. POST with header x-webhook-secret  -> called by a Database Webhook on profiles INSERT/UPDATE.
//                                           Creates two one-time links (approve, reject) and emails the admin.
//  2. GET  ?t=TOKEN                       -> shows a confirmation page (does NOT change anything).
//                                           This stops email link previews (Gmail/Outlook) from approving by accident.
//  3. POST t=TOKEN (form)                 -> marks the token used and sets profiles.status.

import { createClient } from "npm:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const RESEND_KEY = Deno.env.get("RESEND_API_KEY")!;
const ADMIN_EMAIL = Deno.env.get("ADMIN_EMAIL")!;
const FUNC_URL = Deno.env.get("FUNCTION_PUBLIC_URL")!; // https://<project-ref>.supabase.co/functions/v1/approve-student
const WEBHOOK_SECRET = Deno.env.get("WEBHOOK_SECRET")!;
const MAIL_FROM = Deno.env.get("MAIL_FROM") ?? "UniBaazar <onboarding@resend.dev>";
const APP_URL = Deno.env.get("APP_URL") ?? "https://unibaazar.netlify.app";
const TOKEN_HOURS = 72;

const db = createClient(SUPABASE_URL, SERVICE_KEY, { auth: { persistSession: false } });
const enc = new TextEncoder();

function hex(buf: ArrayBuffer | Uint8Array): string {
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function sha256(text: string): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}
function newToken(): string {
  return hex(crypto.getRandomValues(new Uint8Array(32)));
}
function esc(v: unknown): string {
  return String(v ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" } as Record<string, string>)[c]
  );
}
function page(body: string, status = 200): Response {
  return new Response(
    '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
      "<title>UniBaazar admin</title></head>" +
      '<body style="font-family:system-ui,sans-serif;max-width:460px;margin:40px auto;padding:0 16px;color:#1b2033">' +
      body + "</body></html>",
    { status, headers: { "content-type": "text/html; charset=utf-8" } },
  );
}

// 1. Webhook: a student has uploaded their ID photo and is pending -> email the admin.
async function onProfileChange(req: Request): Promise<Response> {
  if (req.headers.get("x-webhook-secret") !== WEBHOOK_SECRET) {
    return new Response("forbidden", { status: 403 });
  }
  const body = await req.json();
  const p = body?.record;
  if (!p || p.status !== "pending" || !p.id_photo) return new Response("skip");

  // Don't send twice: if a live link already exists for this student, stop.
  const { data: live } = await db
    .from("approval_tokens")
    .select("token_hash")
    .eq("profile_id", p.id)
    .is("used_at", null)
    .gt("expires_at", new Date().toISOString())
    .limit(1);
  if (live && live.length) return new Response("already sent");

  const approveT = newToken();
  const rejectT = newToken();
  const expires = new Date(Date.now() + TOKEN_HOURS * 3600e3).toISOString();
  const { error: insErr } = await db.from("approval_tokens").insert([
    { token_hash: await sha256(approveT), profile_id: p.id, action: "approve", expires_at: expires },
    { token_hash: await sha256(rejectT), profile_id: p.id, action: "reject", expires_at: expires },
  ]);
  if (insErr) return new Response("db error: " + insErr.message, { status: 500 });

  const kind = p.role === "faculty" ? "Faculty" : "Student";
  const html =
    `<p><b>Naya sign-up approval ke liye</b></p>` +
    `<p>${esc(p.name)} (${kind})<br>${esc(p.dept)}${p.year ? ", " + esc(p.year) : ""}<br>` +
    `Roll / ID: ${esc(p.roll_no)}<br>Email: ${esc(p.email)}<br>Phone: ${esc(p.phone)}</p>` +
    `<p>ID card photo dekhne ke liye <a href="${APP_URL}">UniBaazar</a> ke Admin tab mein login karo.</p>` +
    `<p>` +
    `<a href="${FUNC_URL}?t=${approveT}" style="display:inline-block;padding:12px 18px;background:#1e7a4c;color:#fff;border-radius:10px;text-decoration:none">Approve</a>` +
    `&nbsp; ` +
    `<a href="${FUNC_URL}?t=${rejectT}" style="display:inline-block;padding:12px 18px;background:#a33;color:#fff;border-radius:10px;text-decoration:none">Reject</a>` +
    `</p>` +
    `<p style="color:#666;font-size:13px">Ye links ${TOKEN_HOURS} ghante tak chalenge aur sirf ek baar use honge.</p>`;

  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${RESEND_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: MAIL_FROM,
      to: [ADMIN_EMAIL],
      subject: `UniBaazar: ${p.name} ko approve karein?`,
      html,
    }),
  });
  if (!r.ok) {
    // Remove the links so the next update can try sending again.
    await db.from("approval_tokens").delete().eq("profile_id", p.id).is("used_at", null);
    return new Response("mail error: " + (await r.text()), { status: 500 });
  }
  return new Response("sent");
}

async function findLiveToken(t: string) {
  const { data } = await db
    .from("approval_tokens")
    .select("profile_id,action,expires_at,used_at")
    .eq("token_hash", await sha256(t))
    .maybeSingle();
  if (!data || data.used_at || new Date(data.expires_at) < new Date()) return null;
  return data;
}

// 2. GET link from the email: show a confirm button only.
async function onLink(url: URL): Promise<Response> {
  const t = url.searchParams.get("t") ?? "";
  const tok = t ? await findLiveToken(t) : null;
  if (!tok) {
    return page(
      "<h2>Link kaam nahi kar raha</h2><p>Ye link expire ho chuka hai ya pehle use ho chuka hai. UniBaazar ke Admin tab se dekh lo.</p>",
      410,
    );
  }
  const { data: p } = await db
    .from("profiles")
    .select("name,dept,year,roll_no,role,status")
    .eq("id", tok.profile_id)
    .maybeSingle();
  if (!p) return page("<h2>Profile nahi mili</h2>", 404);

  const approve = tok.action === "approve";
  const verb = approve ? "Approve" : "Reject";
  const kind = p.role === "faculty" ? "Faculty" : "Student";
  return page(
    `<h2>${verb} karein?</h2>` +
      `<p><b>${esc(p.name)}</b> (${kind})<br>${esc(p.dept)}${p.year ? ", " + esc(p.year) : ""}<br>` +
      `Roll / ID: ${esc(p.roll_no)}</p>` +
      `<p style="color:#666;font-size:13px">Abhi status: ${esc(p.status)}</p>` +
      `<form method="POST" action="${FUNC_URL}">` +
      `<input type="hidden" name="t" value="${esc(t)}">` +
      `<button type="submit" style="padding:12px 18px;border:0;border-radius:10px;color:#fff;font-size:16px;background:${approve ? "#1e7a4c" : "#a33"}">${verb}</button>` +
      `</form>`,
  );
}

// 3. Form POST: consume the token and change the status.
async function onConfirm(req: Request): Promise<Response> {
  const form = await req.formData();
  const t = String(form.get("t") ?? "");
  const now = new Date().toISOString();

  // Only one request can win this update, so a link works once.
  const { data, error } = await db
    .from("approval_tokens")
    .update({ used_at: now })
    .eq("token_hash", await sha256(t))
    .is("used_at", null)
    .gt("expires_at", now)
    .select("profile_id,action")
    .maybeSingle();
  if (error || !data) {
    return page(
      "<h2>Link kaam nahi kar raha</h2><p>Ye link expire ho chuka hai ya pehle use ho chuka hai.</p>",
      410,
    );
  }

  const status = data.action === "approve" ? "approved" : "rejected";
  const { error: upErr } = await db.from("profiles").update({ status }).eq("id", data.profile_id);
  if (upErr) return page(`<h2>Error</h2><p>${esc(upErr.message)}</p>`, 500);

  // Retire the other link for this student too.
  await db.from("approval_tokens").update({ used_at: now }).eq("profile_id", data.profile_id).is("used_at", null);

  return page(
    `<h2>${status === "approved" ? "Approve ho gaya" : "Reject ho gaya"}</h2>` +
      `<p>Aap ye tab band kar sakte hain.</p>`,
  );
}

Deno.serve(async (req) => {
  const url = new URL(req.url);
  try {
    if (req.method === "POST" && req.headers.get("x-webhook-secret")) return await onProfileChange(req);
    if (req.method === "POST") return await onConfirm(req);
    if (req.method === "GET") return await onLink(url);
    return new Response("method not allowed", { status: 405 });
  } catch (e) {
    return new Response("error: " + (e as Error).message, { status: 500 });
  }
});
