Changelog
=========

2.1.0
-----

New
    - Recon: investigate other people or an organisation from public pages,
      independent of your own policy (web tab "Recon"; commands "recon",
      "cases", "case"). Each page where a target appears is kept as evidence
      with the time read (UTC), the server's Last-Modified header, the SHA-256
      of the server's response, the targets found and the text around them.
      Evidence packs (.zip) hold the PDF, JSON, page copies and SHA256SUMS.
    - PDF reports in black and white: for a scan (sites with data that needs
      attention, MITRE ATT&CK techniques and chains, mitigation plan written
      by a local Ollama model when available, otherwise from built-in
      guidance) and for a Recon case. From History, the Atlas, the Findings
      page, "reconcti report N --format pdf" and "reconcti case N --pdf".
    - Help page in the web interface (far right of the menu).

Fixed
    - A name written in capitals with a middle name the policy does not list
      ("JANE MARIE DOE") is now found. On the ExposureBench dev split,
      recall on upper-cased pages rose to 99.4%, the same as unchanged pages.
    - The ATT&CK page showed raw records in the Mitigations column and no
      parent technique names.
    - "reconcti init" no longer replaces an existing policy without asking.

Changed
    - pypdf (reading PDF files) and fpdf2 (writing PDF reports) are now core
      dependencies; the "pdf", "dev" and "bench" extras were removed.
    - requirements.txt lists every core dependency.
    - User-Agent "reconCTI/2.1 (+passive exposure audit)".


2.0.0
-----

    First release of the policy-based engine: exposure policy and verdicts,
    mosaic attack chains, live MITRE ATT&CK, built-in AI, hunt mode, OCR,
    logins, watch mode and the Exposure Atlas web interface. Evaluated on
    ExposureBench (410 held-out synthetic scenarios).
