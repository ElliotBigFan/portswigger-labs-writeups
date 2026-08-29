# XXE labs

Run all XXE labs:

```powershell
docker compose up --build
```

## Lab 1 - Basic XXE

- URL: http://localhost:8001
- Objective: Use an XML external entity to read a local file on the application.
- Account: Not required.

## Lab 2 - XXE to internal service

- URL: http://localhost:8002
- Objective: Use an XML external entity to access an administrative service that exists only within the Docker network.
- Account: Not required.

## Lab 3 - XInclude file retrieval

- URL: http://localhost:8003
- Objective: Inject an XInclude element into the `productId` value to read a local file.
- Account: Not required.

## Lab 4 - Repurposing a local DTD

- URL: http://localhost:8004
- Objective: Use the local DTD `/usr/share/yelp/dtd/docbookx.dtd`, redefine the `ISOamso` entity, and trigger an XML parser error containing the contents of `/etc/passwd`.
- Account: Not required.

These labs have XML external entity resolution enabled by design to facilitate white-box testing.