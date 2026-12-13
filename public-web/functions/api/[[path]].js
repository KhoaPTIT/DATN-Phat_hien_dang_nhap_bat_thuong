export async function onRequest(context) {
    const { request, env } = context;
    const url = new URL(request.url);

    const allowed = [
        "/api/login",
        "/api/login/verify-otp", "/api/login/resend-otp",
        "/api/login/session", "/api/logout"
    ];

    if (!allowed.includes(url.pathname)) {
        return new Response("Not Found", { status: 404 });
    }

    if (request.method !== "POST") {
        return new Response("Method Not Allowed", { status: 405 });
    }

    if (request.headers.get("Origin") !== url.origin) {
        return new Response("Forbidden", { status: 403 });
    }

    const tunnel = await env.DATN_TUNNEL.get("backend_url");
    const clientIP = request.headers.get("CF-Connecting-IP");

    if (!env.DATN_GATEWAY_SECRET || !clientIP) {
        return new Response("Service unavailable", { status: 503 });
    }

    if (!tunnel || !/^https:\/\/[a-z0-9-]+\.trycloudflare\.com$/.test(tunnel)) {
        return Response.json({
            detail: "Server Ubuntu chua san sang."
        }, { status: 503 });
    }

    const body = await request.text();

    if (new TextEncoder().encode(body).length > 4096) {
        return new Response("Payload Too Large", { status: 413 });
    }

    const headers = new Headers({
        "Content-Type": "application/json",
        "User-Agent": request.headers.get("User-Agent") || "",
        "Accept-Language": request.headers.get("Accept-Language") || "",
        "Origin": "https://datn-login.pages.dev",
        "X-DATN-Gateway-Secret": env.DATN_GATEWAY_SECRET,
        "X-DATN-Client-IP": clientIP
    });

    try {
        const response = await fetch(
            tunnel + url.pathname.slice(4),
            {
                method: "POST",
                headers,
                body,
                redirect: "manual"
            }
        );

        return new Response(response.body, {
            status: response.status,
            headers: {
                "Content-Type": response.headers.get("Content-Type") || "application/json",
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff"
            }
        });
    } catch {
        return Response.json({
            detail: "Khong ket noi duoc server Ubuntu."
        }, { status: 503 });
    }
}
