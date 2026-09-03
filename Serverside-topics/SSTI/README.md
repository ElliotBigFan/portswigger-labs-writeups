# SSTI labs

Run all SSTI labs:

```powershell
docker compose up --build
```

## Lab 1 - SSTI in an unknown language with a documented exploit

- URL: http://localhost:8005 (vulnerable), http://localhost:8006 (fixed variant, side by side)
- Objective: Identify the template engine, find the documented Handlebars exploit published by @Zombiehelp54, and execute arbitrary JavaScript that deletes `/home/carlos/morale.txt`.
- Account: Not required.

The vulnerable app is a Node.js storefront that splices the `message` query parameter directly into a Handlebars template source string and compiles it server-side. The template engine is Handlebars (JavaScript), and the engine version is pinned to `4.0.12` because the documented prototype-chain exploit stops working once the proto-access whitelisting added in later 4.x releases kicks in.

> These labs intentionally keep the vulnerable template-compilation patterns and expose `require` globally so the documented exploit works verbatim, mirroring the original lab environment. Use them only in an isolated Docker network for white-box training.