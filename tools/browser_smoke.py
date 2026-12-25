#!/usr/bin/env python3
"""Teste do console em /certinel/: python tools/browser_smoke.py DIRETORIO_SITE.

Usa Playwright Python e Chromium já instalados. Por padrão exige o catálogo do
site. --catalogo permite testar os recursos web com um catálogo já gerado sem
copiá-lo. --sintetico fornece a matriz em memória. Nenhum dos modos executa o
gerador ou grava um relatório. --chromium aceita um executável local.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Callable
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from typing import TYPE_CHECKING, Iterator

if TYPE_CHECKING:
    from playwright.sync_api import Browser, Locator, Page, Response, Route, WebSocketRoute

PREFIX = "/certinel/"
MIME = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
    "catalogo.json": "application/json; charset=utf-8",
}
STATES = {"ok": "Em dia", "warning": "Alerta", "critical": "Crítico", "error": "Erro"}
REASONS = {
    "valid": "Dentro da validade", "expiring": "Próximo do vencimento",
    "expired": "Validade encerrada", "not_yet_valid": "Validade ainda não iniciada",
    "invalid_container": "Contêiner ilegível",
}


def fixture() -> bytes:
    """Resultados literais de teste; nenhuma regra de classificação é executada."""
    base = datetime(2030, 1, 15, 12, tzinfo=timezone.utc)
    offsets = [0, 7, 30, 60]
    policies = [
        dict(id="padrao", label="Operação", warning_days=30, critical_days=7),
        dict(id="antecipada", label="Planejamento", warning_days=60, critical_days=14),
    ]
    ok, warn = ("ok", "valid"), ("warning", "expiring")
    expired, future, bad = ("critical", "expired"), ("critical", "not_yet_valid"), ("error", "invalid_container")
    # Os dois PFX têm a mesma origem. A amostra ilegível não expõe nenhuma data.
    cases = [
        ("pem-valido", "Referência <PEM>", "PEM", -1, 180, [(ok, ok)] * 4),
        ("pfx-ok", "Pacote legível", "PFX", -1, 45, [(ok, warn), (ok, warn), (warn, warn), (expired, expired)]),
        ("pfx-ilegivel", "Pacote ilegível", "PFX", -1, 45, [(bad, bad)] * 4),
        ("der-limite", "Limite de sete dias", "DER", -1, 7,
         [(("critical", "expiring"), ("critical", "expiring"))] + [(expired, expired)] * 3),
        ("p7b-aviso", "Pacote de distribuição", "PKCS#7", -1, 30, [(warn, warn)] * 2 + [(expired, expired)] * 2),
        ("pem-futuro", "Início futuro", "PEM", 7, 90, [(future, future), (ok, ok), (ok, warn), (warn, warn)]),
        ("der-vencido", "Validade encerrada", "DER", -30, -1, [(expired, expired)] * 4),
    ]
    scenes = []
    for key, title, fmt, start, end, pairs in cases:
        samples = []
        for n, pair in zip(offsets, pairs):
            for policy, (status, reason) in zip(policies, pair):
                readable = key != "pfx-ilegivel"
                samples.append(dict(
                    offset=n, policy=policy["id"], status=status, reason=reason,
                    not_before=(base + timedelta(days=start)).isoformat() if readable else None,
                    not_after=(base + timedelta(days=end)).isoformat() if readable else None,
                    remaining_seconds=(end - n) * 86400 if readable else None,
                ))
        scenes.append(dict(id=key, title=title, format=fmt, detail=f"Amostra fictícia: {title}.",
                           action=f"Conferir a leitura de {title}.", samples=samples))
    return json.dumps(dict(schema=1, base_time=base.isoformat(), offsets=offsets,
                           policies=policies, scenarios=scenes), ensure_ascii=False).encode("utf-8")


@contextmanager
def site(directory: Path, catalog: bytes | None) -> Iterator[tuple[str, Event]]:
    """Expõe somente os recursos do console. O teste HTTP também roda com doctest.

    >>> from http.client import HTTPConnection
    >>> from urllib.parse import urlsplit
    >>> assets = Path(__file__).resolve().parents[1] / "web"
    >>> with site(assets, fixture()) as (url, missing):
    ...     addr = urlsplit(url)
    ...     conn = HTTPConnection(addr.hostname, addr.port, timeout=5)
    ...     def get(path):
    ...         conn.request("GET", path)
    ...         response = conn.getresponse()
    ...         return response.status, response.read()
    ...     status, html = get(PREFIX)
    ...     status, b'href="./style.css"' in html, b'src="./app.js"' in html
    ...     [get(PREFIX + n)[0] for n in ("style.css", "app.js")]
    ...     status, payload = get(PREFIX + "catalogo.json")
    ...     status, [len(s["samples"]) for s in json.loads(payload)["scenarios"]]
    ...     missing.set()
    ...     [get(path)[0] for path in (PREFIX + "catalogo.json", "/app.js")]
    ...     missing.clear()
    ...     get(PREFIX + "catalogo.json")[0]
    ...     conn.close()
    (200, True, True)
    [200, 200]
    (200, [8, 8, 8, 8, 8, 8, 8])
    [404, 404]
    200
    """
    missing = Event()
    paths = {PREFIX: "index.html", **{PREFIX + name: name for name in MIME}}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            name = paths.get(self.path)
            if name is None or (name == "catalogo.json" and missing.is_set()):
                self.send_error(404)
                return
            if name == "catalogo.json" and catalog is not None:
                payload = catalog
            else:
                path = directory / name
                if path.resolve() != path or not path.is_file():
                    self.send_error(404)
                    return
                payload = path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", MIME[name])
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args: object) -> None:
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}{PREFIX}", missing
        finally:
            server.shutdown()
            thread.join()


def require(test: bool, message: str) -> None:
    if not test:
        raise AssertionError(message)


@contextmanager
def guarded_page(browser: Browser, url: str, *, mobile: bool = False, block_session: bool = False,
                 catalog_reads: int = 1, javascript: bool = True) -> Iterator[tuple[Page, Counter[str]]]:
    context = browser.new_context(locale="pt-BR", timezone_id="UTC", service_workers="block",
                                  java_script_enabled=javascript, is_mobile=mobile, has_touch=mobile,
                                  reduced_motion="reduce" if mobile else "no-preference",
                                  viewport={"width": 360 if mobile else 1280, "height": 800})
    allowed = {url, *(url + name for name in MIME)}
    requests: Counter[str] = Counter()
    faults: list[str] = []

    def guard(route: Route) -> None:
        target = route.request.url
        requests[target] += 1
        if target not in allowed or route.request.method != "GET":
            faults.append("Requisição fora dos recursos GET permitidos")
            route.abort()
        else:
            route.continue_()

    def block_socket(socket: WebSocketRoute) -> None:
        faults.append("A interface tentou abrir WebSocket")
        socket.close()

    try:
        context.set_default_timeout(5000)
        context.route("**/*", guard)
        context.route_web_socket("**/*", block_socket)
        context.on("weberror", lambda error: faults.append(str(error.error)))
        context.on("response", lambda r: faults.append(f"Recurso estático retornou HTTP {r.status}")
                   if r.url != url + "catalogo.json" and not r.ok else None)
        context.expose_function("smokeFault", faults.append)
        context.add_init_script("""(() => {
            document.addEventListener('securitypolicyviolation', e => window.smokeFault(`CSP: ${e.effectiveDirective}`));
            const storage = Object.getOwnPropertyDescriptor(window, 'localStorage');
            Object.defineProperty(window, 'localStorage', { get() {
                window.smokeFault('A interface acessou localStorage'); return storage.get.call(window);
            }});
            const cookie = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
            Object.defineProperty(document, 'cookie', {
                get() { window.smokeFault('A interface leu cookies'); return cookie.get.call(document); },
                set(v) { window.smokeFault('A interface escreveu cookies'); cookie.set.call(document, v); }
            });
        })();""")
        if block_session:
            context.add_init_script("""Object.defineProperty(window, 'sessionStorage', { get() {
                throw new DOMException('Armazenamento da aba bloqueado', 'SecurityError');
            }});""")
        yield context.new_page(), requests
        require(not context.cookies(), "O navegador guardou um cookie")
        require(not faults, "; ".join(faults))
        required = {url, url + "style.css"}
        if javascript:
            required.add(url + "app.js")
        require(required <= requests.keys(), "Recursos estáticos incompletos")
        actual = requests[url + "catalogo.json"]
        require(actual == catalog_reads, f"Esperadas {catalog_reads} leituras do catálogo; observadas {actual}")
    finally:
        context.close()


def check_login(page: Page) -> None:
    from playwright.sync_api import expect

    expect(page.locator("#login-view")).to_be_visible()
    expect(page.locator("#console-view")).to_have_count(1)
    expect(page.locator("#console-view")).to_be_hidden()
    expect(page.locator("#login-title")).to_have_attribute("tabindex", "-1")
    expect(page.locator("#skip-link")).to_have_attribute("href", "#login-title")


def open_login(page: Page, url: str, requests: Counter[str], *, reload: bool = False) -> None:
    before = requests[url + "catalogo.json"]
    if reload:
        page.reload()
    else:
        page.goto(url)
    check_login(page)
    require(requests[url + "catalogo.json"] == before, "O login buscou o catálogo antes de entrar")


def policy_control(console: Locator) -> Locator:
    return console.get_by_role("combobox", name="Política de avaliação", exact=True)


def fetch_catalog(page: Page, url: str, action: Callable[[], object], status: int = 200) -> Response:
    with page.expect_response(url + "catalogo.json") as received:
        action()
    response = received.value
    require(response.request.method == "GET" and response.request.resource_type == "fetch",
            "O catálogo precisa ser lido por fetch GET no subcaminho do site")
    require(response.status == status, f"Catálogo: esperado HTTP {status}, recebido {response.status}")
    return response


def enter(page: Page, url: str, profile: str = "padrao", *, status: int = 200) -> Response:
    from playwright.sync_api import expect

    form = page.locator("#login-view #login-form")
    submit = form.get_by_role("button", name="Entrar no console", exact=True)
    expect(submit).to_have_id("login-submit")
    response = fetch_catalog(page, url, submit.click, status)
    console = page.locator("#console-view")
    expect(console).to_be_visible()
    expect(page.locator("#login-view")).to_be_hidden()
    expect(console.locator("#page-title")).to_be_focused()
    if status == 200:
        expect(console.locator("#dashboard")).to_be_visible()
        expect(policy_control(console)).to_have_value(profile)
    return response


def view_detail(console: Locator, scene: dict, cell: dict) -> None:
    for field, expected in {
        "title": scene["title"], "format": scene["format"], "description": scene["detail"],
        "action": scene["action"], "reason": REASONS[cell["reason"]], "status": STATES[cell["status"]],
    }.items():
        require(console.locator(f"#detail-{field}").text_content() == expected,
                f"Campo {field} divergente em {scene['id']}")
    for field, value in [("start", cell["not_before"]), ("end", cell["not_after"])]:
        entry = console.locator(f"#detail-{field}")
        if value is None:
            require(entry.inner_text() == "Não disponível" and not entry.locator("time").count(),
                    "Uma data foi inferida sem leitura")
        else:
            require(entry.locator("time").get_attribute("datetime") == value, "Data diferente da amostra")
    balance = console.locator("#detail-remaining").inner_text()
    if cell["remaining_seconds"] is None:
        require(balance == "Não disponível", "Saldo desconhecido exibido como duração")
    else:
        require(bool(balance) and balance != "Não disponível", "Saldo da amostra ausente")


def desktop(page: Page, url: str, requests: Counter[str]) -> int:
    open_login(page, url, requests)
    require(page.locator("html").get_attribute("lang") == "pt-BR", "Idioma do documento incorreto")
    require(page.locator('meta[http-equiv="Content-Security-Policy"]').count() == 1, "CSP ausente")
    data = enter(page, url).json()
    before = requests.total()
    console = page.locator("#console-view")
    rows = console.locator("#scenario-list button")
    chosen = console.locator('#scenario-list button[aria-pressed="true"]')
    policy = policy_control(console)
    scenes = data["scenarios"]
    indices = {s["id"]: i for i, s in enumerate(scenes)}
    cells = [{(c["offset"], c["policy"]): c for c in s["samples"]} for s in scenes]
    require(data["offsets"] == [0, 7, 30, 60] and {p["id"] for p in data["policies"]} == {"padrao", "antecipada"},
            "A matriz precisa ter as quatro datas e as duas políticas")
    require(console.get_by_role("radio", name="Data base", exact=True).is_checked()
            and chosen.get_attribute("data-scenario") == "pem-valido", "Seleção inicial incorreta")
    rows.nth(indices["pfx-ok"]).click()
    require(console.locator("#detail-status").inner_text() == "Em dia" and console.locator("#detail-remaining").inner_text() == "45 d",
            "O PFX de 45 dias não está em dia na operação")
    policy.select_option("antecipada")
    require(chosen.get_attribute("data-scenario") == "pfx-ok" and console.locator("#detail-status").inner_text() == "Alerta",
            "O mesmo PFX precisa entrar em alerta no planejamento")
    rows.nth(indices["pfx-ilegivel"]).click()
    require(console.locator("#detail-reason").inner_text() == "Contêiner ilegível" and
            all(console.locator("#detail-" + key).inner_text() == "Não disponível" for key in ("start", "end", "remaining")),
            "O PFX ilegível precisa distinguir falha de leitura de validade")

    checked = 0
    base = datetime.fromisoformat(data["base_time"].replace("Z", "+00:00"))
    for p in data["policies"]:
        policy.select_option(p["id"])
        for n in data["offsets"]:
            console.get_by_role("radio", name=f"+{n} dias" if n else "Data base", exact=True).check()
            instant = console.locator("#clock-date").get_attribute("datetime")
            require(datetime.fromisoformat(instant.replace("Z", "+00:00")) == base + timedelta(days=n), "Relógio incorreto")
            samples = [table[n, p["id"]] for table in cells]
            counts = Counter(cell["status"] for cell in samples)
            for state in ("all", *STATES):
                control = console.locator(f'[data-filter="{state}"]')
                control.click()
                indices_shown = [i for i, c in enumerate(samples) if state == "all" or c["status"] == state]
                visible = rows.filter(visible=True).evaluate_all("els => els.map(e => e.dataset.scenario)")
                require(visible == [scenes[i]["id"] for i in indices_shown], f"Filtro incorreto: {state}")
                require(control.get_attribute("aria-pressed") == "true", "Filtro sem indicação de seleção")
                count = len(scenes) if state == "all" else counts[state]
                require(control.get_by_text(str(count), exact=True).is_visible(), "Contador divergente")
                if not visible:
                    require(console.locator("#empty").is_visible() and console.locator("#detail-body").is_hidden() and not chosen.count(),
                            "Filtro vazio manteve um diagnóstico")
                    console.get_by_role("button", name="Mostrar todos", exact=True).click()
                    require(console.locator('[data-filter="all"]').get_attribute("aria-pressed") == "true", "Filtro não foi limpo")
                elif state != "all":
                    require(chosen.get_attribute("data-scenario") in visible, "Seleção fora do filtro")
                    for i in indices_shown:
                        rows.nth(i).click()
                        view_detail(console, scenes[i], samples[i])
                        checked += 1
    require(checked == sum(len(s["samples"]) for s in scenes) == 56,
            f"Esperadas 56 amostras no diagnóstico; conferidas {checked}")
    require(requests.total() == before, "A consulta da matriz gerou nova requisição")
    require(page.evaluate("sessionStorage.length === 0"), "Entrada sem opt-in deixou preferência na aba")
    open_login(page, url, requests, reload=True)
    return checked


def tab_to(page: Page, target: Locator, key: str = "Tab") -> None:
    # Limita o percurso a uma volta, sem supor a posição do crachá no formulário.
    for _ in range(page.locator("a[href], input, button, select, [tabindex]").count() + 2):
        if target.evaluate("el => el === document.activeElement"):
            return
        page.keyboard.press(key)
    raise AssertionError("O controle não foi alcançado pela ordem de tabulação")


def visit_about(page: Page, view: Locator, *, touch: bool = False) -> None:
    from playwright.sync_api import expect

    link = view.get_by_role("link", name="Sobre", exact=True)
    expect(link).to_have_attribute("href", "#sobre")
    if touch:
        link.tap()
    else:
        tab_to(page, link)
        page.keyboard.press("Enter")
    about = page.locator("section#sobre")
    expect(about).to_have_count(1)
    expect(about).to_be_focused()
    expect(about.get_by_role("heading", name="Sobre o Certinel", exact=True)).to_be_visible()
    expect(about).to_contain_text("Juliano Vince de Campos")


def fits_mobile(page: Page) -> None:
    require(page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth"
                          " && document.documentElement.clientWidth <= 360"),
            "Conteúdo fora da largura móvel de 360 px")


def mobile_view(page: Page, url: str, requests: Counter[str]) -> None:
    from playwright.sync_api import expect

    open_login(page, url, requests)
    before = requests.total()
    login = page.locator("#login-view")
    form = login.locator("#login-form")
    radios = 'input[type="radio"][name="perfil-demo"]'
    standard = form.locator(radios + '[value="padrao"]')
    planning = form.locator(radios + '[value="antecipada"]')
    remember = form.locator("#lembrar-aba")
    stage = login.locator("#badge-stage")
    flip = login.locator("#flip-badge")
    expect(form.locator(radios)).to_have_count(2)
    expect(standard).to_be_checked()
    expect(planning).not_to_be_checked()
    expect(remember).to_have_role("checkbox")
    expect(remember).not_to_be_checked()
    expect(login.locator('input:not([type=radio], [type=checkbox], [type=button], [type=submit], [type=hidden]), '
                         'textarea, [role=textbox], [contenteditable]:not([contenteditable=false i])')).to_have_count(0)
    expect(flip).to_have_role("button")
    expect(flip).to_have_attribute("type", "button")
    expect(flip).not_to_have_accessible_name("")
    expect(flip).to_have_attribute("aria-pressed", "false")
    expect(stage).to_have_attribute("data-face", "frente")
    expect(stage).to_have_attribute("data-profile", "padrao")
    require(page.evaluate("matchMedia('(prefers-reduced-motion: reduce)').matches"), "Movimento reduzido inativo")
    fits_mobile(page)

    skip = page.locator("#skip-link")
    title = login.locator("#login-title")
    if title.evaluate("el => el === document.activeElement"):
        tab_to(page, skip, "Shift+Tab")
    else:
        page.keyboard.press("Tab")
    expect(skip).to_be_focused()
    page.keyboard.press("Enter")
    expect(title).to_be_focused()
    tab_to(page, flip)
    for key, face, pressed in [("Space", "verso", "true"), ("Enter", "frente", "false")]:
        page.keyboard.press(key)
        expect(flip).to_be_focused()
        expect(flip).to_have_attribute("aria-pressed", pressed)
        expect(stage).to_have_attribute("data-face", face)
        require(stage.evaluate("""el => !el.getAnimations({subtree: true}).some(a =>
            a.playState === 'running' && a.effect.getComputedTiming().activeDuration > 1 &&
            a.effect.getKeyframes().some(k => 'rotate' in k || 'transform' in k))"""),
                "O crachá animou o giro com a preferência de movimento reduzido")
        fits_mobile(page)
    standard.press("ArrowRight")
    expect(planning).to_be_checked()
    expect(stage).to_have_attribute("data-profile", "antecipada")
    remember.check()
    remember.uncheck()
    require(requests.total() == before, "Mudar perfil, lembrar a aba ou virar o crachá fez requisição")

    enter(page, url, "antecipada")
    console = page.locator("#console-view")
    console.get_by_role("radio", name="Data base", exact=True).press("ArrowRight")
    expect(console.get_by_role("radio", name="+7 dias", exact=True)).to_be_checked()
    console.locator('[data-scenario="pfx-ok"]').click()
    expect(console.locator("#detail-status")).to_have_text("Alerta")
    console.get_by_role("link", name="Ir para o diagnóstico", exact=True).press("Enter")
    expect(console.locator("#detail-heading")).to_be_focused()
    fits_mobile(page)
    warning = console.locator('[data-filter="warning"]')
    warning.tap()
    visit_about(page, console, touch=True)
    expect(warning).to_have_attribute("aria-pressed", "true")


def remember_entry(page: Page, url: str, requests: Counter[str], *, blocked: bool = False) -> None:
    from playwright.sync_api import expect

    open_login(page, url, requests)
    if not blocked:
        page.evaluate("sessionStorage.setItem('smoke:controle', 'preservar')")
    before = requests.total()
    form = page.locator("#login-form")
    form.locator('input[name="perfil-demo"][value="antecipada"]').check()
    form.locator("#lembrar-aba").check()
    require(requests.total() == before, "A escolha de entrada com opt-in fez requisição")
    enter(page, url, "antecipada")
    if blocked:
        note = page.locator("#entry-note")
        expect(note).to_be_visible()
        expect(note).not_to_have_text("")
    else:
        require(page.evaluate("sessionStorage.length > 1"), "O opt-in não gravou a preferência na aba")
        # A outra aba compartilha origem e cookies, mas não a sessão da primeira.
        other = page.context.new_page()
        open_login(other, url, requests)
        other.close()
        fetch_catalog(page, url, page.reload)
        console = page.locator("#console-view")
        expect(console.locator("#dashboard")).to_be_visible()
        expect(page.locator("#login-view")).to_be_hidden()
        expect(policy_control(console)).to_have_value("antecipada")
        before = requests.total()
        exit_demo = page.locator("#exit-demo")
        expect(exit_demo).to_have_accessible_name("Sair da demonstração")
        exit_demo.click()
        check_login(page)
        expect(page.locator("#login-title")).to_be_focused()
        require(page.evaluate("sessionStorage.length === 1 && sessionStorage.getItem('smoke:controle') === 'preservar'"),
                "Sair deve limpar somente a preferência da demonstração")
        require(requests.total() == before, "Sair da demonstração fez requisição")
    open_login(page, url, requests, reload=True)


def missing_catalog(page: Page, url: str, requests: Counter[str], missing: Event) -> None:
    from playwright.sync_api import expect

    open_login(page, url, requests)
    console = page.locator("#console-view")
    missing.set()
    try:
        enter(page, url, status=404)
        expect(console.get_by_role("heading", name="Catálogo indisponível", exact=True)).to_be_visible()
        expect(console.locator("#dashboard")).to_be_hidden()
        expect(console.locator("#clock")).to_be_hidden()
        expect(console.locator("#announcement")).to_have_role("status")
        expect(console.locator("#announcement")).to_contain_text("não foi encontrado")
    finally:
        missing.clear()
    retry = console.get_by_role("button", name="Tentar novamente", exact=True)
    recovered = fetch_catalog(page, url, retry.click)
    expect(console.get_by_role("heading", name="Catálogo indisponível", exact=True)).to_be_hidden()
    expect(console.locator("#dashboard")).to_be_visible()
    expect(console.locator("#clock")).to_be_visible()
    expect(console.locator("#scenario-list button")).to_have_count(len(recovered.json()["scenarios"]))
    expect(policy_control(console)).to_be_focused()


def success_report(source: str, checked: int) -> str:
    """Preserva no relatório a contagem efetiva das amostras percorridas.

    >>> success_report("do site", 56).startswith("OK: catálogo do site, 56 amostras,")
    True
    """
    return (f"OK: catálogo {source}, {checked} amostras, filtros, teclado a 360 px com movimento reduzido, "
            "Sobre por teclado sem JavaScript e por toque no console, "
            f"entrada e saída, preferência por aba, armazenamento bloqueado e recuperação de 404 em {PREFIX}.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("diretorio", metavar="DIRETORIO_SITE", type=Path)
    catalog_source = parser.add_mutually_exclusive_group()
    catalog_source.add_argument("--sintetico", action="store_true", help="usar a matriz em memória")
    catalog_source.add_argument("--catalogo", type=Path, metavar="ARQUIVO", help="servir este catálogo local já gerado")
    parser.add_argument("--chromium", metavar="EXECUTAVEL", type=Path, help="usar este Chromium local")
    args = parser.parse_args()
    directory = args.diretorio.resolve()
    if not directory.is_dir():
        parser.error("DIRETORIO_SITE deve ser o diretório que contém index.html")
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError:
        parser.exit(2, "Requisito ausente: Playwright para Python. Use um ambiente com Playwright e Chromium instalados.\n")
    try:
        catalog, source = None, "do site"
        if args.sintetico:
            catalog, source = fixture(), "em memória"
        elif args.catalogo:
            catalog, source = args.catalogo.read_bytes(), "do arquivo local"
        with site(directory, catalog) as (url, missing), sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, executable_path=str(args.chromium) if args.chromium else None)
            try:
                with guarded_page(browser, url, javascript=False, catalog_reads=0) as (page, requests):
                    open_login(page, url, requests)
                    visit_about(page, page.locator("#login-view"))
                with guarded_page(browser, url) as (page, requests):
                    checked = desktop(page, url, requests)
                with guarded_page(browser, url, mobile=True) as (page, requests):
                    mobile_view(page, url, requests)
                for blocked in (False, True):
                    with guarded_page(browser, url, block_session=blocked, catalog_reads=1 if blocked else 2) as (page, requests):
                        remember_entry(page, url, requests, blocked=blocked)
                with guarded_page(browser, url, catalog_reads=2) as (page, requests):
                    missing_catalog(page, url, requests, missing)
            finally:
                browser.close()
    except (AssertionError, Error, KeyError, ValueError, OSError) as exc:
        print(f"Falha no teste do console: {exc}", file=sys.stderr)
        return 1
    print(success_report(source, checked))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
