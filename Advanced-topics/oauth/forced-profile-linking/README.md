# Lab: Forced OAuth profile linking

> **PortSwigger Web Security Academy — PRACTITIONER** · white-box reimplementation (Python/aiohttp + Docker)
>
> **Objective:** use a CSRF attack to attach YOUR social media profile to the admin's blog account, then "Log in with social media" as yourself and land in the admin's account. Delete carlos.
>
> **Accounts:** blog `wiener:peter` · social `peter.wiener:hotdog`

A white-box recreation: one process plays the **blog** (`blog.lvh.me:4200`) and the **social network** (`social.lvh.me:4200`), routed by Host header.

---

## 1. TL;DR — run it

```bash
docker compose up --build
```

| Site | URL | Role |
|---|---|---|
| Blog | http://blog.lvh.me:4200 | client app with "Attach a social profile" |
| Social network | http://social.lvh.me:4200 | OAuth provider |

```bash
python tests/verify_forced_link.py   # full chain (plain Python, no deps)
```

---

## 2. The challenge

The blog's "Attach a social profile" flow is a standard OAuth code flow whose callback is `GET /oauth-linking?code=...`. The authorization request carries **no `state` parameter**, so nothing binds the callback to the user who started the flow:

- If the attacker can obtain a **valid authorization code for their own social account** and then make the victim's browser visit `/oauth-linking?code=ATTACKER-CODE`, the victim's account gets linked to the attacker's social profile.
- The attacker then uses "Log in with social media" — authenticating with **their own** social credentials — and is signed in to the victim's account.

---

## 3. Step-by-step solution (mirrors the official one)

1. Log in to the blog as `wiener:peter`; note the "Attach a social profile" option.
2. Complete the attach flow once with the social credentials (`peter.wiener:hotdog`) — observe the `GET /oauth-linking?code=...` callback has **no state**.
3. Re-run the flow but **drop** the `/oauth-linking?code=...` request (so the code stays valid). Copy its URL.
4. Deliver `https://blog.../oauth-linking?code=STOLEN-CODE` inside an iframe to the victim (admin). Their browser completes the flow, linking **your** profile to **their** account.
5. Log out, click "Log in with social media" → you are the admin. Delete carlos.

Raw transcript ([evidence/raw-forced-link-transcript.txt](evidence/raw-forced-link-transcript.txt)).

---

## 4. White-box: the vulnerable code

**The state-less authorization request** (`server.py` → `attach_social`): builds `/auth?client_id=...&redirect_uri=.../oauth-linking&response_type=code` with **no state parameter**.

**The CSRF-able callback** (`server.py` → `oauth_linking`):

```python
async def oauth_linking(request):
    blog_user = BLOG_SESSIONS.get(request.cookies.get("blog_session"))
    code = request.query.get("code", "")
    entry = CODES.pop(code)
    LINKS[blog_user] = entry["social_user"]   # ← links the CURRENT session's account
```

Nothing ties `code` to the initiating user — whoever's browser presents a valid code gets the social profile linked to **their** account. A single-owner model (`OWNER_OF[social] = blog_user`) mirrors the real lab: once the admin's account is forced to link your profile, that profile belongs to their account — and you can log in with it.

Data flow:

```
attacker: attach flow → drop /oauth-linking?code=ATTACKER   (code stays valid)
victim (admin, logged in): iframe → GET /oauth-linking?code=ATTACKER
   → OWNER_OF[attacker's social profile] = admin's account
attacker: /social-login → OAuth flow → code → /social-callback
   → signed in as the OWNER of that profile = admin
```

---

## 5. The fixes

| Layer | Flaw | Fix |
|---|---|---|
| Authorization request | no `state` parameter | send a cryptographically random state bound to the session |
| Callback | accepts any valid code | verify state before linking; reject codes issued to other sessions |
| Linking | silent account takeover via profile ownership | require re-authentication / email confirmation before linking or logging in via a profile |
| Code lifetime | dropped codes remain valid | short TTL + single-use enforcement server-side |

---

## 6. Learning checklist

- [ ] Spot the missing `state` in the attach flow.
- [ ] Obtain a valid code for your own social account without consuming it.
- [ ] Force-link your profile to the victim's account via an iframe.
- [ ] Log in "with social media" as yourself and land in the victim's account.

---

*White-box reimplementation for the [PortSwigger Labs write-ups collection](../../../README.md). Source: PortSwigger Web Security Academy — [Forced OAuth profile linking](https://portswigger.net/web-security/oauth/lab-oauth-forced-oauth-profile-linking).*