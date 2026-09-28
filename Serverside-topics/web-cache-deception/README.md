# Web cache deception

This topic contains one local white-box recreation of PortSwigger's **Exploiting exact-match cache rules for web cache deception** lab.

Start the topic from this directory:

~~~powershell
docker compose up --build -d
~~~

Open `http://localhost:3210` and log in with `wiener:peter`. The local exploit server is available at `http://localhost:8894`.

The writeups are available in both languages:

- Vietnamese: [`WRITEUP-VN.md`](WRITEUP-VN.md)
- English: [`WRITEUP.md`](WRITEUP.md)

The shop uses the local images in [`shared/assets`](shared/assets), and the lab header links directly to the local Exploit server.

Stop the topic with:

~~~powershell
docker compose down
~~~
