# nano-shield

[![CI](https://github.com/gologerke-lgtm/nano-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/gologerke-lgtm/nano-shield/actions/workflows/ci.yml)

**Zero-dependency static security scanner, secret detector, and runtime HTTP rate-limiting shield for Node.js.**

Part of the zero-dependency **[nano-ops-cli](https://github.com/gologerke-lgtm/nano-ops-cli)** DevSecOps ecosystem.

## Installation

~~~bash
git clone https://github.com/gologerke-lgtm/nano-shield.git
cd nano-shield
npm link
~~~

## Usage

~~~js
import { scanDirectory, createShield } from "nano-shield";

const findings = await scanDirectory("./src");
const shield = createShield({ rateLimitMax: 100, rateLimitWindowMs: 60_000 });
~~~


## Testing

~~~bash
npm test
~~~

## License

MIT
