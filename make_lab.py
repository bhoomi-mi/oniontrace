import os
import subprocess
import sys

PLAN = [(1, "email"), (2, "template"), (3, "btc"), (4, "tracker"), (5, "none")]

PAGES = {
    2: """<!doctype html>
<html><head><title>Lab Shop 2</title></head><body>
<div><h1>Lab Shop 2 (our own test service)</h1>
<ul><li>Item A</li><li>Item B</li><li>Item C</li></ul>
<table><tr><td>price list</td></tr></table></div>
<p>Contact: shop2@lab.example.test</p>
</body></html>
""",
    3: """<!doctype html>
<html><head><title>Lab Shop 3</title></head><body>
<h1>Lab Shop 3 (our own test service)</h1>
<section><p>Fake testnet donation address: tb1qlabshop3exampleaddress0000000abc</p></section>
<p>Contact: shop3@lab.example.test</p>
</body></html>
""",
    4: """<!doctype html>
<html><head><title>Lab Shop 4</title>
<script>var analytics_id = "UA-900004-1";</script></head><body>
<h1>Lab Shop 4 (our own test service)</h1>
<footer><p>Contact: shop4@lab.example.test</p></footer>
</body></html>
""",
    5: """<!doctype html>
<html><head><title>Lab Shop 5 (control)</title></head><body>
<h1>Lab Shop 5 (our own test service)</h1>
<p>Contact: shop5@lab.example.test</p>
<p>Control shop: no leaks planted.</p>
<blockquote>Nothing to see here.</blockquote>
</body></html>
""",
}


def build_files():
    for name in ("Dockerfile", "torrc", "start.sh"):
        if not os.path.exists(f"lab/shop1/{name}"):
            sys.exit(f"lab/shop1/{name} is missing - run this from ~/oniontrace")
    for n, html in PAGES.items():
        os.makedirs(f"lab/shop{n}/site", exist_ok=True)
        for name in ("Dockerfile", "torrc", "start.sh"):
            with open(f"lab/shop1/{name}") as src, open(f"lab/shop{n}/{name}", "w") as dst:
                dst.write(src.read())
        with open(f"lab/shop{n}/site/index.html", "w") as f:
            f.write(html)

    lines = ["services:"]
    for n, _ in PLAN:
        lines += [f"  shop{n}:", f"    build: ./lab/shop{n}", f"    container_name: shop{n}",
                  "    restart: unless-stopped", "    volumes:", f"      - shop{n}_tor:/var/lib/tor"]
    lines.append("volumes:")
    lines += [f"  shop{n}_tor:" for n, _ in PLAN]
    with open("docker-compose.yml", "w") as f:
        f.write("\n".join(lines) + "\n")
    print("Written: lab/shop2..shop5 and docker-compose.yml")


def write_addresses():
    out = []
    for n, leak in PLAN:
        r = subprocess.run(["sudo", "docker", "exec", f"shop{n}", "cat", "/var/lib/tor/hs/hostname"],
                           capture_output=True, text=True)
        addr = r.stdout.strip()
        if r.returncode != 0 or not addr.endswith(".onion"):
            sys.exit(f"shop{n} has no address yet (is it running? give Tor a minute): {r.stderr.strip()}")
        out.append(f"{addr} {leak}")
    with open("lab_addresses.txt", "w") as f:
        f.write("\n".join(out) + "\n")
    print("Written lab_addresses.txt:")
    print("\n".join(out))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "addresses":
        write_addresses()
    else:
        build_files()
