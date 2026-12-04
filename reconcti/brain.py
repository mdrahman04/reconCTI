"""The built-in local AI: a small sentence-embedding model that runs on the CPU.

No API, no account, no extra program to install. The first time it is needed reconCTI
downloads all-MiniLM-L6-v2 (Apache-2.0, ~90 MB, ONNX) into ~/.reconcti/models and checks
that it behaves exactly like the reference model before using it. After that it works
offline. Text never leaves the machine.

What it is used for:
    meaning match   a topic with `describe:` matches pages that talk about it in other words
    namesakes       a page that shows only your name is compared with what you said about
                    yourself (`about:` in the policy); a clearly different person -> not_you
    page type       sites with no known domain or wording cue get a category by meaning
    focused crawl   links are ranked by how close their anchor text is to what you watch
    hunting         `reconcti hunt` plans searches, ranks results and follows the best leads

Everything degrades gracefully: if the model can't be loaded, reconCTI works as before.
"""
from __future__ import annotations

import hashlib
import io
import os
import re
import tarfile
import threading
from typing import Callable, Dict, List, Optional, Sequence, Tuple

MODEL_NAME = "all-MiniLM-L6-v2"
HF_REV = "c9745ed1d9f207416be6d2e6f8de32d1f16199bf"
HF_BASE = f"https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/{HF_REV}/"
NPM_TARBALL = "https://registry.npmjs.org/@xcidos/genesis-memory-model/-/genesis-memory-model-0.1.0-alpha.1.tgz"
SHA = {"model.onnx": "6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452",
       "tokenizer.json": "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037"}
# sentence-transformers' published similarities for these sentences with this model
SELF_TEST = (["The weather is lovely today.", "It's so sunny outside!", "He drove to the stadium."],
             [[1.0, 0.6660, 0.1046], [0.6660, 1.0, 0.1411], [0.1046, 0.1411, 1.0]])

# Calibrated on the development split of ExposureBench (see bench/); never on the test split.
THRESHOLDS = {"topic": 0.46, "namesake": 0.55, "category": 0.44, "category_margin": 0.02}  # calibrated on ExposureBench dev (seed 7)

CATEGORY_PROTOTYPES: Dict[str, List[str]] = {
    "paste": ["raw text paste shared anonymously, plain text dump with no formatting",
              "pasted text: list of emails and passwords, created by guest, expires never"],
    "breach": ["selling leaked database dump, fresh breach data, escrow accepted, BTC or Monero",
               "combolist of hacked accounts, email password lines, credentials for sale on a leak forum"],
    "data_broker": ["people search result: full name, age, current address, phone number, relatives, "
                    "background check and public records report",
                    "find anyone: opt out of our people finder, view the full report on this person"],
    "forum": ["forum thread with replies, posted by a member, joined date, reputation, quote, reply",
              "discussion board topic: original post and comments from other users"],
    "social": ["social media profile with followers, following, posts, likes and a short bio",
               "tweet or status update with replies, reposts and likes"],
    "code": ["source code repository with files, commits, branches and a README",
             "configuration file with environment variables, API keys and settings"],
    "academic": ["university staff profile: lecturer, research interests, publications, office hours",
                 "academic paper abstract, authors, affiliations, journal and conference proceedings"],
    "news": ["news article with headline, reporter byline, published date and quotes",
             "local news report about an event, sports result or court case"],
    "cloud_doc": ["shared document or spreadsheet anyone with the link can view, owner, last edited",
                  "file sharing page: download this file, shared folder contents"],
    "gov": ["official government register of companies, officers, filings and appointments",
            "public sector record: council, court listing, planning application, gazette notice"],
    "personal_site": ["my personal homepage and blog: about me, my projects, contact me",
                      "personal blog post written in the first person by the site owner"],
    "search": ["search results page listing links and snippets for a query"],
}


def home_models() -> str:
    from .store import home_dir
    return os.environ.get("RECONCTI_MODEL_DIR") or os.path.join(home_dir(), "models", MODEL_NAME)


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def deps_ok() -> bool:
    try:
        import numpy  # noqa: F401
        import onnxruntime  # noqa: F401
        import tokenizers  # noqa: F401
        return True
    except Exception:
        return False


def download(log: Callable[[str], None] = print, session=None, dest: Optional[str] = None) -> str:
    """Fetch the model once. Tries Hugging Face (pinned revision), then a pinned npm mirror."""
    import requests
    dest = dest or home_models()
    os.makedirs(dest, exist_ok=True)
    s = session or requests.Session()
    s.headers.setdefault("User-Agent", "reconCTI/2 model download")
    try:
        for name, remote in (("tokenizer.json", "tokenizer.json"), ("model.onnx", "onnx/model.onnx")):
            tmp = os.path.join(dest, name + ".part")
            log(f"[*] downloading {MODEL_NAME} {name} (one time)…")
            with s.get(HF_BASE + remote, stream=True, timeout=60) as r:
                r.raise_for_status()
                with open(tmp, "wb") as f:
                    for chunk in r.iter_content(1 << 20):
                        f.write(chunk)
            os.replace(tmp, os.path.join(dest, name))
        return dest
    except Exception as e:
        log(f"[~] Hugging Face download failed ({e.__class__.__name__}); trying the npm mirror")
    r = s.get(NPM_TARBALL, timeout=120)
    r.raise_for_status()
    with tarfile.open(fileobj=io.BytesIO(r.content), mode="r:gz") as tf:
        for name, member in (("model.onnx", "package/onnx/model.onnx"), ("tokenizer.json", "package/tokenizer.json")):
            data = tf.extractfile(member).read()
            if hashlib.sha256(data).hexdigest() != SHA[name]:
                raise RuntimeError(f"npm mirror {name}: checksum mismatch, refusing to use it")
            with open(os.path.join(dest, name), "wb") as f:
                f.write(data)
    return dest


class Brain:
    _inst: Optional["Brain"] = None
    _lock = threading.Lock()

    def __init__(self, path: str):
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer
        self.np = np
        so = ort.SessionOptions()
        so.intra_op_num_threads = max(1, min(4, os.cpu_count() or 1))
        so.log_severity_level = 3
        self.sess = ort.InferenceSession(os.path.join(path, "model.onnx"), sess_options=so,
                                         providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.sess.get_inputs()}
        self.tok = Tokenizer.from_file(os.path.join(path, "tokenizer.json"))
        self.tok.enable_truncation(256)
        self.tok.enable_padding()
        self._cache: Dict[str, object] = {}
        self._run_lock = threading.Lock()
        self._protos = None
        self.calls = 0

    # ------------------------------------------------------------ loading
    @classmethod
    def get(cls, log: Callable[[str], None] = print, allow_download: bool = True) -> Optional["Brain"]:
        with cls._lock:
            if cls._inst is not None:
                return cls._inst or None
            if not deps_ok():
                log("[~] built-in AI unavailable: pip install onnxruntime tokenizers numpy")
                cls._inst = False  # type: ignore
                return None
            path = home_models()
            have = all(os.path.exists(os.path.join(path, n)) for n in SHA)
            try:
                if not have:
                    if not allow_download:
                        cls._inst = False  # type: ignore
                        return None
                    download(log)
                b = Brain(path)
                if not b.self_test():
                    log("[!] built-in AI: the model failed its self-test; not using it")
                    cls._inst = False  # type: ignore
                    return None
                cls._inst = b
                return b
            except Exception as e:
                log(f"[~] built-in AI unavailable ({e.__class__.__name__}: {e}); continuing without it")
                cls._inst = False  # type: ignore
                return None

    @classmethod
    def reset(cls) -> None:
        cls._inst = None

    def self_test(self) -> bool:
        sents, ref = SELF_TEST
        e = self.embed(sents)
        sim = e @ e.T
        return bool(self.np.all(self.np.abs(sim - self.np.array(ref)) < 0.002))

    # ------------------------------------------------------------ embeddings
    def embed(self, texts: Sequence[str]):
        np = self.np
        out = [None] * len(texts)
        todo = []
        for i, t in enumerate(texts):
            k = hashlib.blake2b(t.encode("utf-8", "ignore"), digest_size=12).hexdigest()
            v = self._cache.get(k)
            if v is None:
                todo.append((i, k, t))
            else:
                out[i] = v
        for b in range(0, len(todo), 32):
            chunk = todo[b:b + 32]
            enc = self.tok.encode_batch([t for _, _, t in chunk])
            ids = np.array([x.ids for x in enc], dtype=np.int64)
            am = np.array([x.attention_mask for x in enc], dtype=np.int64)
            feed = {"input_ids": ids, "attention_mask": am}
            if "token_type_ids" in self.inputs:
                feed["token_type_ids"] = np.zeros_like(ids)
            with self._run_lock:
                hs = self.sess.run(None, feed)[0]
                self.calls += 1
            v = (hs * am[..., None]).sum(1) / np.maximum(am.sum(1, keepdims=True), 1)
            v = v / np.maximum(np.linalg.norm(v, axis=1, keepdims=True), 1e-9)
            for (i, k, _), row in zip(chunk, v):
                if len(self._cache) > 50000:
                    self._cache.clear()
                self._cache[k] = row
                out[i] = row
        return np.vstack(out) if out else np.zeros((0, 384), dtype=np.float32)

    def sim(self, a: str, b: str) -> float:
        e = self.embed([a, b])
        return float(e[0] @ e[1])

    @staticmethod
    def passages(text: str, words: int = 60, stride: int = 30, limit: int = 64) -> List[Tuple[int, int, str]]:
        """Overlapping word windows: (char_start, char_end, text)."""
        toks = [(m.start(), m.end()) for m in re.finditer(r"\S+", text)]
        out = []
        if not toks:
            return out
        for i in range(0, max(1, len(toks) - words + stride), stride):
            seg = toks[i:i + words]
            if not seg:
                break
            out.append((seg[0][0], seg[-1][1], text[seg[0][0]:seg[-1][1]]))
            if len(out) >= limit:
                break
        return out

    def best_passage(self, query: str, text: str) -> Tuple[float, int, int]:
        ps = self.passages(text)
        if not ps:
            return 0.0, 0, 0
        e = self.embed([query] + [p[2] for p in ps])
        sims = e[1:] @ e[0]
        i = int(sims.argmax())
        return float(sims[i]), ps[i][0], ps[i][1]

    # ------------------------------------------------------------ uses
    def page_category(self, text: str, title: str = "") -> Tuple[Optional[str], float]:
        if self._protos is None:
            names, sents = [], []
            for c, ps in CATEGORY_PROTOTYPES.items():
                for p in ps:
                    names.append(c)
                    sents.append(p)
            self._protos = (names, self.embed(sents))
        names, P = self._protos
        head = (title + "\n" + text)[:4000]
        ps = [p[2] for p in self.passages(head, words=80, stride=80, limit=6)] or [head]
        E = self.embed(ps)
        sims = (E @ P.T).max(axis=0)        # best passage for each prototype
        best: Dict[str, float] = {}
        for n, s in zip(names, sims):
            best[n] = max(best.get(n, -1.0), float(s))
        ranked = sorted(best.items(), key=lambda x: -x[1])
        (c1, s1), (_, s2) = ranked[0], ranked[1]
        if s1 >= THRESHOLDS["category"] and s1 - s2 >= THRESHOLDS["category_margin"]:
            return c1, s1
        return None, s1

    def same_person(self, profile: str, text: str, start: int, end: int) -> float:
        """Similarity between what the owner says about themselves and the text around a name."""
        s = max(0, start - 400)
        e = min(len(text), end + 400)
        return self.sim(profile, text[s:e])

    def link_score(self, goal_vec, link: str, anchor: str) -> float:
        words = re.sub(r"[/_\-.?=&]+", " ", re.sub(r"^https?://", "", link))
        v = self.embed([(anchor + " " + words).strip()[:300]])[0]
        return float(v @ goal_vec)


def profile_text(policy) -> str:
    """What the owner said about themselves, for telling them apart from namesakes."""
    about = getattr(policy, "about", "") or ""
    bits = [about] if about else []
    for a in policy.attributes:
        if a.kind == "employer":
            bits.append("works at " + ", ".join(a.values))
        elif a.kind == "address":
            town = [p.strip() for p in a.values[0].split(",")[1:2]]
            if town:
                bits.append("lives in " + town[0])
        elif a.kind == "username":
            bits.append("online as " + ", ".join(a.values))
    return ". ".join(bits)
