const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS"
};

function jsonResponse(body: Record<string, string>, status: number) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });
}

async function responseMessage(response: Response, fallback: string) {
  const body = await response.text();
  if (!body) return fallback;
  try {
    const parsed = JSON.parse(body);
    return parsed.msg || parsed.message || parsed.error_description || parsed.error || fallback;
  } catch {
    return body.slice(0, 240) || fallback;
  }
}

Deno.serve(async (request: Request) => {
  if (request.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }
  if (request.method !== "POST") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const authorization = request.headers.get("Authorization");
  if (!supabaseUrl || !anonKey || !serviceRoleKey || !authorization) {
    return jsonResponse({ error: "The invitation service is not configured." }, 500);
  }

  try {
    const userResponse = await fetch(`${supabaseUrl}/auth/v1/user`, {
      headers: { apikey: anonKey, Authorization: authorization }
    });
    if (!userResponse.ok) return jsonResponse({ error: "Please sign in again." }, 401);
    const user = await userResponse.json();

    const profileResponse = await fetch(
      `${supabaseUrl}/rest/v1/ncl_app_users?select=role&user_id=eq.${encodeURIComponent(user.id)}&limit=1`,
      { headers: { apikey: anonKey, Authorization: authorization } }
    );
    if (!profileResponse.ok) {
      return jsonResponse({ error: await responseMessage(profileResponse, "Could not verify administrator access.") }, 403);
    }
    const profiles = await profileResponse.json();
    if (!Array.isArray(profiles) || !profiles[0] || profiles[0].role !== "admin") {
      return jsonResponse({ error: "Administrator access is required to invite team members." }, 403);
    }

    let input: Record<string, unknown>;
    try {
      input = await request.json();
    } catch {
      return jsonResponse({ error: "The invitation request was not valid JSON." }, 400);
    }
    const email = typeof input.email === "string" ? input.email.trim().toLowerCase() : "";
    const displayName = typeof input.display_name === "string" ? input.display_name.trim() : "";
    const redirectTo = typeof input.redirect_to === "string" ? input.redirect_to : "";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      return jsonResponse({ error: "Enter a valid email address." }, 400);
    }
    if (!displayName || displayName.length > 80) {
      return jsonResponse({ error: "Enter a name between 1 and 80 characters." }, 400);
    }

    const requestOrigin = request.headers.get("Origin");
    let redirectUrl: URL;
    try {
      redirectUrl = new URL(redirectTo);
    } catch {
      return jsonResponse({ error: "The sign-in link address is invalid." }, 400);
    }
    if (!requestOrigin || redirectUrl.origin !== requestOrigin ||
        (redirectUrl.protocol !== "https:" && redirectUrl.hostname !== "localhost")) {
      return jsonResponse({ error: "Invitations must return to this app's secure link." }, 400);
    }

    const inviteResponse = await fetch(
      `${supabaseUrl}/auth/v1/invite?redirect_to=${encodeURIComponent(redirectUrl.toString())}`,
      {
        method: "POST",
        headers: {
          apikey: serviceRoleKey,
          Authorization: `Bearer ${serviceRoleKey}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ email, data: { display_name: displayName } })
      }
    );
    if (!inviteResponse.ok) {
      return jsonResponse({
        error: await responseMessage(inviteResponse, "Supabase could not send the invitation.")
      }, inviteResponse.status);
    }
    return jsonResponse({ message: "Invitation sent." }, 200);
  } catch (error) {
    console.error("Team member invitation failed.", error);
    return jsonResponse({ error: "Could not send the team invitation. Please try again." }, 500);
  }
});
