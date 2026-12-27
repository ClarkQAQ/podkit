const assert = require('node:assert/strict')
const { once } = require('node:events')
const { existsSync } = require('node:fs')
const { createServer } = require('node:http')
const { chromium } = require('playwright-core')

async function main() {
    const shell = '/usr/lib/chromium/chromium-headless-shell'
    const browser = await chromium.launch({
        executablePath: existsSync(shell) ? shell : '/usr/lib/chromium/chrome',
        headless: true,
        timeout: 120000,
    })
    const server = createServer((request, response) => {
        response.setHeader('Content-Type', 'text/html')
        response.end(`<!doctype html><style>
            body { margin: 0; background: #ffeedd }
            main { position: absolute; inset: 25% }
        </style><main></main><script>
            document.title = 'PodKit ' + (6 * 7)
            document.querySelector('main').style.backgroundColor = '#227799'
        </script>`)
    })
    try {
        server.listen(0, '127.0.0.1')
        await once(server, 'listening')
        const page = await browser.newPage({ viewport: { width: 320, height: 180 } })
        const response = await page.goto(`http://127.0.0.1:${server.address().port}/`)
        assert.equal(response.status(), 200)
        assert.equal(await page.title(), 'PodKit 42')
        process.stdout.write(await page.screenshot())
    } finally {
        server.close()
        await browser.close()
    }
}

main().catch(error => {
    console.error(error)
    process.exitCode = 1
})
