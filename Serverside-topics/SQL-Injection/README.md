# SQL injection labs

This topic contains four local PortSwigger-style practice labs. Each lab folder includes its own application source, Dockerfile, Compose file, requirements, and English/Vietnamese writeups.

| Lab | Folder | URL | Technique |
|---|---|---|---|
| Blind SQL injection with time delays and information retrieval | [Lab-01-Time-Delays](Lab-01-Time-Delays/) | http://localhost:8501 | Conditional timing oracle |
| Blind SQL injection with out-of-band interaction | [Lab-02-OOB-Interaction](Lab-02-OOB-Interaction/) | http://localhost:8502 | OOB interaction |
| Blind SQL injection with out-of-band data exfiltration | [Lab-03-OOB-Exfiltration](Lab-03-OOB-Exfiltration/) | http://localhost:8503 | OOB data exfiltration |
| SQL injection with filter bypass via XML encoding | [Lab-04-XML-Encoding](Lab-04-XML-Encoding/) | http://localhost:8504 | XML decoding discrepancy |

To run one lab independently, open its folder in a terminal and run:

~~~powershell
docker compose up --build -d
docker compose down
~~~

The topic-level Compose file can still start all four together. Do not run it at the same time as a per-lab Compose file because they use the same host ports. The OOB labs expose a local /interactions.php collector; it simulates callbacks and does not require Burp Collaborator.
