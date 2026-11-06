# NoSQL injection labs

Each lab is independently runnable and contains its own application source, Dockerfile, Compose file, dependencies, and bilingual writeups.

| Lab | Folder | URL | Technique |
|---|---|---|---|
| Exploiting NoSQL injection to extract data | [Lab-01-Extract-Data](Lab-01-Extract-Data/) | http://localhost:8601 | Boolean inference through a $where-style predicate |
| Exploiting NoSQL operator injection to extract unknown fields | [Lab-02-Operator-Unknown-Fields](Lab-02-Operator-Unknown-Fields/) | http://localhost:8602 | Operator injection and hidden-field enumeration |

Run from the selected lab folder:

~~~powershell
docker compose up --build -d
docker compose down
~~~

The topic-level Compose file can start both labs together; avoid running both modes at once because the host ports overlap.
