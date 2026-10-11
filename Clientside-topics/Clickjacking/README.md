# Clickjacking labs

This topic contains local white-box recreations of two PortSwigger Web Security Academy clickjacking labs. The target applications intentionally omit clickjacking defenses so that the iframe overlay can be observed in a local browser.

## Services

| Service | URL | Purpose |
| --- | --- | --- |
| DOM XSS target | http://localhost:3221/feedback | Target page with a DOM XSS sink triggered by a click |
| Multistep target | http://localhost:3222/login | Account page with delete and confirmation actions |
| Exploit server | http://localhost:3223 | Stores, views, and delivers attacker-controlled HTML |

## Start and stop

Run these commands from the directory containing this topic's `docker-compose.yml`:

```powershell
docker compose up --build -d
docker compose ps
docker compose down
```

Use `wiener:peter` for the multistep target. The exploit server deliberately renders the stored body as HTML and provides separate links for both target labs, matching the role of the hosted Exploit server in the official labs.

## Lab references

- [Exploiting clickjacking vulnerability to trigger DOM-based XSS](https://portswigger.net/web-security/clickjacking/lab-exploiting-to-trigger-dom-based-xss)
- [Multistep clickjacking](https://portswigger.net/web-security/clickjacking/lab-multistep)

## Notes

- Test in Chrome, as in the official labs.
- Login to the multistep target in the same browser before opening the exploit server. The local target and exploit server use different ports but remain on `localhost`.
- `/reset` and `/status` are local test endpoints and are not part of the visible lab workflow.

