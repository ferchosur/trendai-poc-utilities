# File Security

Tools for TrendAI Vision One File Security PoCs. One subfolder per tool, each with its own README.md.

| Tool | Description |
|---|---|
| [file-security-sdk-nodejs-demo](file-security-sdk-nodejs-demo/) | Web demo (Node.js/Express) that scans uploaded files in memory with the File Security SDK and only stores clean files |
| [file-security-sdk-go-radiografia](file-security-sdk-go-radiografia/) | "X-ray" web app (Go) that scans uploads with the File Security SDK and shows what happens to the file on the server: byte ranges requested by the cloud engine, memory, disk, CPU, gRPC dialogue |
