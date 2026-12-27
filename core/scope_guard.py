import time
import urllib.parse
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

class ScopeGuardClient:
    def __init__(self, scope_file="data/scope.txt", rate_limit_sec=1.0, user_agent="TermuxSecurityToolkit/7.0"):
        self.scope_file = scope_file
        self.rate_limit_sec = rate_limit_sec
        self.last_request_time = 0.0
        self.allowed_domains = self._load_scope()
        self.session = requests.Session()
        retry = Retry(total=3, backoff_factor=0.5, status_forcelist=[500, 502, 503, 504], allowed_methods=["GET", "HEAD", "OPTIONS"])
        self.session.mount("https://", HTTPAdapter(max_retries=retry))
        self.session.mount("http://", HTTPAdapter(max_retries=retry))
        self.session.headers.update({"User-Agent": user_agent})

    def _load_scope(self):
        try:
            with open(self.scope_file, "r") as f:
                return [line.strip().lower() for line in f if line.strip() and not line.startswith("#")]
        except FileNotFoundError:
            return []

    def is_in_scope(self, url):
        hostname = urllib.parse.urlparse(url).hostname
        if not hostname:
            return False
        hostname = hostname.lower()
        if hostname in ("127.0.0.1", "localhost"):
            return True
        return any(hostname == domain or hostname.endswith("." + domain) for domain in self.allowed_domains)

    def safe_get(self, url, **kwargs):
        if not self.is_in_scope(url):
            raise PermissionError(f"[BLOCKED] '{url}' is NOT in {self.scope_file}!")

        elapsed = time.time() - self.last_request_time
        if elapsed < self.rate_limit_sec:
            time.sleep(self.rate_limit_sec - elapsed)

        self.last_request_time = time.time()
        return self.session.get(url, timeout=10, **kwargs)
