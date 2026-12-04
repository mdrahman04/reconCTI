reconCTI
========

Context-aware exposure intelligence from passive reconnaissance.

reconCTI finds where your personal data appears on the public web (and, if you
choose, on Tor onion sites) and judges every finding against rules you write
yourself: where each piece of data is meant to appear, and where it must never
appear. It maps what it finds to MITRE ATT&CK, works out which attack chains
the pieces complete together, and tells you what to remove first. A separate
Recon mode collects dated, checksummed evidence about other people or an
organisation from public pages.

Everything runs on your own computer. The command line and the local web
interface share the same engine and the same history.

Version 2.1.0. Licence: MIT.


Contents
--------

    1.  Requirements
    2.  Installation
    3.  Quick start
    4.  The exposure policy
    5.  Command reference
    6.  Recon: investigating others
    7.  Reports
    8.  Optional components
    9.  Files and environment variables
    10. Project layout
    11. Safety, privacy and ethics
    12. Licence and acknowledgements


1. Requirements
---------------

    Python          3.9 or later (tested on 3.13)
    Platforms       Linux, macOS, Windows (WSL recommended when using Tor)
    Disk            about 100 MB for the built-in AI model, downloaded once
    Network         only for the sites you scan and the services you enable


2. Installation
---------------

    git clone <repository-url> reconCTI
    cd reconCTI
    python3 -m venv .venv
    . .venv/bin/activate              (Windows: .venv\Scripts\activate)
    pip install -e .

Optional extras, installed the same way:

    pip install -e ".[ocr]"           text in images and scanned PDFs
    pip install -e ".[js]"            JavaScript pages and browser logins
    pip install -e ".[all]"           all of the above

After installing JavaScript support, run once:

    playwright install chromium

Without installing the package, every command also works as
"python -m reconcti ..." from the project folder.


3. Quick start
--------------

    reconcti demo                     scan a built-in fake persona, offline, and
                                      score the result against ground truth
    reconcti demo --web               the same, then open the web interface
    reconcti init                     guided setup of your own exposure policy
    reconcti scan --discover          first real scan, with web search
    reconcti web                      web interface at http://127.0.0.1:8777

The web interface has a Help page that explains every screen. This README
covers the command line.


4. The exposure policy
----------------------

The policy is a YAML file (default ~/.reconcti/policy.yaml) that lists your
data and the rules for each item. "reconcti init" writes it for you;
"reconcti init --example" writes a commented example to edit by hand.

    owner: Jane Doe
    about: "Jane Doe, lecturer in cyber security at Example University"
    identity:
      - id: name
        kind: name
        values: ["Jane A. Doe"]
        expected: ["uni.example.ac.uk", "category:academic", "linkedin.com"]
        forbidden: ["category:paste", "category:breach", "category:data_broker", "onion"]
      - id: work_email
        kind: email
        values: ["jane.doe@uni.example.ac.uk"]
        expected: ["uni.example.ac.uk/staff/*"]
        forbidden: ["category:paste", "category:breach", "onion"]
      - id: mobile
        kind: phone
        values: ["+44 7700 900123"]
        forbidden: ["*"]
    sites: ["https://uni.example.ac.uk/staff/jane-doe"]
    settings: {depth: 2, max_pages: 60, discovery: true}

Rules (in "expected" and "forbidden"):

    example.com             the domain and all its subdomains
    example.com/staff/*     a URL pattern
    category:<name>         paste, breach, data_broker, forum, social, code,
                            academic, news, search, onion, cloud_doc, gov,
                            personal_site
    onion                   any .onion site
    *                       anywhere

A specific domain or URL in "expected" beats a broad "forbidden" rule, so
"never, except on my own site" can be written directly. A place that no rule
covers gives the verdict "unexpected"; set "unlisted: expected" in settings to
quieten those.

Kinds of data:

    personal        name, email, phone, username, address, dob, national_id,
                    passport, card, bank_account, password, employer, other
    keyword         a codename or phrase; sees through l33t spelling, separators
                    and plurals; one-letter typos only with "typos: true"
    pattern         "regex:...", "cidr:203.0.113.0/24" or
                    "lookalike:example.com" (typo-squat and homoglyph domains)
    topic           a value near signal words ("near", "window") or described
                    in a sentence for the built-in AI ("describe")

Verdicts:

    compromise      breach-shaped evidence: a combo list or dump, or a secret
                    next to your login
    violation       found where the policy says it must never appear
    unexpected      no rule covers the place; decide and add a rule
    expected        found where you allowed it; used only for the mosaic
                    (attack chain) analysis
    not_you         the AI judged the page to be about a namesake

Your own domain lists for categories go in ~/.reconcti/categories.yaml:

    paste: [mypaste.example]
    data_broker: [local-broker.example]


5. Command reference
--------------------

General form:

    reconcti [-p POLICY] COMMAND [OPTIONS]

The -p option (path to the policy file) goes before the command.

init
    Guided setup of the exposure policy.

        reconcti init                 ask questions and write the policy
        reconcti init --example       write a commented example instead
        reconcti init --force         replace an existing policy without asking

scan
    One scan with your policy. Options override the policy's settings for this
    run only.

        --site URL                    extra page to crawl (repeatable)
        --depth N                     link depth from each starting page
        --max-pages N                 page budget
        --workers N                   parallel fetches
        --discover / --no-discover    search the web for your data
        --search PROVIDER             duckduckgo (default), brave, searxng
        --onion-search                search the Ahmia onion index
        --tor                         read .onion sites through Tor
        --ocr                         read text in images and scanned PDFs
        --js                          render JavaScript pages (Playwright)
        --login URL                   log in to this site first (repeatable)
        --no-login                    never ask to log in
        --breach-lookup               ask XposedOrNot about your emails
        --breach-provider NAME        xposedornot or hibp
        --ai                          second opinion from a local Ollama model
        --ai-model NAME               Ollama model (default llama3.2:3b)
        --no-brain                    do not use the built-in AI
        --ignore-robots               only for sites you own or may test
        --offline                     do not refresh the ATT&CK data
        --all                         also list expected findings
        --html FILE, --json FILE      write a report

    Examples:

        reconcti scan
        reconcti scan --discover --ocr --max-pages 150
        reconcti scan --site https://forum.example/thread/123 --html report.html

hunt
    Agent-style search that needs no starting pages: plans queries from your
    policy and an optional goal, ranks results with the built-in AI, reads the
    best leads, follows the most promising links and learns new queries.
    Takes the same options as scan, plus:

        GOAL                          optional plain-language goal
        --rounds N                    search rounds (default 5)

        reconcti hunt
        reconcti hunt "my work email in a data leak" --max-pages 120

watch
    Repeat the scan and print only new findings. Takes the scan options, plus:

        --every INTERVAL              e.g. 30m, 6h, 1d (default 24h)
        --once                        one cycle, for cron or systemd timers
        -v, --verbose                 print the scan log

        reconcti watch --every 12h
        0 8 * * *  reconcti watch --once          (crontab line)

recon
    Investigate people or an organisation other than you. See section 6.

cases, case
    List Recon cases, and print or export one.

        reconcti cases [--limit N]
        reconcti case N [--pdf FILE] [--json FILE] [--zip FILE]

runs, show, report
    List past scans, print one, or export it.

        reconcti runs [--limit N]
        reconcti show N [--all]
        reconcti report N [--format html|json|pdf] [--out FILE] [--open]
        reconcti report N --format pdf --ai       plan written by Ollama

web
    Start the local web interface.

        reconcti web [--port 8777] [--open]
        reconcti web --host 0.0.0.0               reachable from your network;
                                                  anyone who can reach the port
                                                  can see your findings

demo
    Run the offline synthetic-persona demo and score it against ground truth.

        reconcti demo [--web] [--ai] [--no-ocr] [--html FILE] [-v]

ai
    The built-in AI (all-MiniLM-L6-v2, ONNX, runs on the CPU).

        reconcti ai status            is it installed and working
        reconcti ai setup             download it now (otherwise on first use)
        reconcti ai setup --from DIR  install from a folder on an offline machine
        reconcti ai test "TEXT"       show how it reads a piece of text

attack
    The local MITRE ATT&CK knowledge base.

        reconcti attack status
        reconcti attack update [--source github|taxii]
        reconcti attack lookup T1589
        reconcti attack lookup phishing

tor-check
    Check that the Tor SOCKS proxy works.

        reconcti tor-check [--proxy socks5h://127.0.0.1:9150]

pwcheck
    Check a password against known breaches. Only the first five characters of
    its SHA-1 hash are sent (Have I Been Pwned k-anonymity).

        reconcti pwcheck


6. Recon: investigating others
------------------------------

Recon looks for other people or an organisation on public pages, independent
of your own policy. A typical case: a company presented your work as its own,
and you know some of the people involved.

    reconcti recon --title "Falcon dispute" \
        --org "Acme Labs Ltd" \
        --name "John Smith" --name "Mary O'Neil" \
        --keyword "Project Falcon" \
        --goal "Acme Labs presenting my radar method as their own" \
        --pdf falcon.pdf --zip falcon-evidence.zip

Options:

    --name NAME           a person (repeatable)
    --org NAME            an organisation; also matches without Ltd, Inc, LLC ...
    --keyword TEXT        a word or phrase, e.g. a project name (repeatable)
    --email, --username, --phone
    --site URL            a page to start from (repeatable)
    --goal TEXT           what you are looking for; ranks pages by meaning
    --title TEXT          a name for the case
    --no-search           read only the --site pages and their links
    --search PROVIDER     duckduckgo (default), brave, searxng
    --max-pages N         page budget (default 80)
    --rounds N            search rounds (default 5)
    --depth N, --workers N, --ocr, --js, --no-brain
    --pdf FILE            evidence report
    --json FILE           evidence records
    --zip FILE            evidence pack: PDF, JSON, a text copy of every page
                          and SHA256SUMS
    -v, --verbose         print every page as it is read

For every page where a target appears, the case records the address and
title, the time it was read (UTC), the server's Last-Modified header, the
SHA-256 of exactly what the server sent, which targets appear on the page
and the text around them. Pages that show two or more targets together are
listed first; a page with one name only may be about a namesake.

Recon reads public pages only. It does not log in, query breach databases,
visit .onion sites, post or download files, score people or draft removal
letters. Use it only for a lawful purpose, such as collecting evidence for a
dispute, and check the data-protection law that applies to you before
keeping or sharing personal data about others.


7. Reports
----------

    Scan, PDF           reconcti report N --format pdf
                        Black and white. Lists only the sites with data that
                        needs attention (compromise, violation, unexpected),
                        with masked values; the MITRE ATT&CK techniques and the
                        complete attack chains; and a mitigation plan. With
                        --ai (or "ai: true" in the policy, from the web) the
                        plan is written by a local Ollama model and labelled as
                        such; only kinds of data, sites and verdicts are given
                        to it. Otherwise the plan comes from reconCTI's own
                        guidance. Site-specific actions and the official ATT&CK
                        mitigations follow.
    Scan, HTML/JSON     reconcti report N --format html|json
    Recon, PDF          reconcti case N --pdf FILE
    Recon, evidence     reconcti case N --zip FILE
                        Check a pack later with: sha256sum -c SHA256SUMS

The web interface offers the same files from History, the Atlas and each
Recon case.


8. Optional components
----------------------

Built-in AI
    Nothing to do: on first use reconCTI downloads all-MiniLM-L6-v2 (ONNX,
    about 90 MB) at a pinned revision, checks its SHA-256 and runs a self-test.
    Turn it off with --no-brain or "brain: off" in settings.

Ollama (second opinion, Ask panel, PDF mitigation plan)
    Install from https://ollama.com, then:
        ollama pull llama3.2:3b
        reconcti scan --ai

OCR
    pip install -e ".[ocr]", then --ocr or "ocr: true".

JavaScript pages and browser logins
    pip install -e ".[js]" and playwright install chromium, then --js.

Tor
    Install Tor (for example "sudo apt install tor") or use Tor Browser's proxy
    on port 9150 via the "tor_proxy" setting. Then use --tor and check with
    "reconcti tor-check".

Search providers and keys
    DuckDuckGo needs nothing. For Brave Search set BRAVE_API_KEY; for Have I
    Been Pwned set HIBP_API_KEY. Without the variable, a scan asks for the key
    and uses it for that run only. For SearXNG set "search_provider: searxng"
    and "searxng_url" in settings.

Logins
    When a page needs a login, reconCTI asks: log in yourself in a browser
    window (recommended; two-factor authentication works), type a username and
    password for this run only, or skip. Declare sites in advance with --login
    or a "logins:" list. reconCTI never creates accounts or solves CAPTCHAs, and
    warns about platforms whose terms forbid automated access.


9. Files and environment variables
----------------------------------

    ~/.reconcti/policy.yaml        your exposure policy (owner-only permissions)
    ~/.reconcti/reconcti.db        history of scans and Recon cases (SQLite)
    ~/.reconcti/attack_index.json  cached MITRE ATT&CK data
    ~/.reconcti/models/            the built-in AI model
    ~/.reconcti/categories.yaml    your own category domain lists (optional)

    RECONCTI_HOME       use another folder instead of ~/.reconcti
    RECONCTI_POLICY     default policy file
    RECONCTI_MODEL_DIR  folder holding the built-in AI model
    BRAVE_API_KEY       Brave Search API key
    HIBP_API_KEY        Have I Been Pwned API key
    NO_COLOR            plain terminal output


10. Project layout
------------------

    reconcti/
        cli.py          command line
        scanner.py      scan pipeline
        recon.py        Recon investigations and evidence packs
        policy.py       exposure policy and rule matching
        variants.py     name, email, phone and date variants
        detect.py       matching, credential lines, nearby personal data
        watch.py        keyword, pattern and topic matchers
        context.py      site category and page type
        engine.py       verdicts, severity, ATT&CK mapping, actions
        mosaic.py       attack chains built from combined exposures
        fetch.py        polite HTTP and Tor fetcher, PDF and JavaScript
        crawler.py      concurrent and focused crawler
        hunt.py         agent-style search-and-read loop
        discovery.py    web and onion search, breach lookup
        auth.py         login walls, browser and form logins
        ocr.py          on-device OCR
        brain.py        built-in AI model (ONNX)
        assist.py       how a scan uses the built-in AI
        ai.py           optional Ollama verifier
        attack.py       live MITRE ATT&CK knowledge base
        store.py        SQLite history
        report.py       HTML and JSON reports
        pdfreport.py    PDF reports
        concierge.py    to-do list, removal letters, questions
        suggest.py      suggested allow and block lists
        graph.py        Atlas graph model
        demo.py         synthetic persona sites and ground truth
        web/            local web interface (Flask)
        data/           ATT&CK snapshot and report fonts
    docs/index.html     one-page browser demo for GitHub Pages
    tools/              script that rebuilds docs/index.html

To publish the browser demo, enable GitHub Pages for the "docs" folder. After
changing the engine, rebuild it with:

    python tools/build_pages.py --repo https://github.com/<account>/reconCTI


11. Safety, privacy and ethics
------------------------------

reconCTI is built for self-assessment and for authorised research. Watch your
own data, or data you have written consent to monitor; use Recon only for a
lawful purpose.

    - It reads public pages and search results, honours robots.txt and limits
      the request rate for every host.
    - It logs in only when you say so, with your own account, for one run, and
      then only reads: it never posts, buys, downloads leaked archives or
      follows logout links.
    - Passwords, sessions and API keys are used once and never saved.
    - Your policy, history and reports stay in ~/.reconcti, readable only by
      you. Stored snippets mask passwords and other sensitive values.
    - The web interface listens on 127.0.0.1 only, checks the Host header and
      protects every form against cross-site requests.
    - Data leaves your computer only through features you turn on: web search
      (the search terms), breach lookup (your email addresses) and the password
      check (a five-character hash prefix).

Check local law before visiting dark-web markets.


12. Licence and acknowledgements
--------------------------------

MIT licence; see LICENSE.

MITRE ATT&CK(R) data (c) The MITRE Corporation. This work is reproduced and
distributed with the permission of The MITRE Corporation. Third-party notices
(ATT&CK, the all-MiniLM-L6-v2 model, the DejaVu fonts, Pyodide) are in NOTICE.
