"""Marcas conhecidas e a comparação "este domínio imita uma marca?".

Três jeitos de um domínio usar uma marca que não é dele:

* **nome exato fora do domínio oficial**: ``paypal.com.conta-verificada.test``
  ou ``paypal-seguranca.test``. O rótulo ``paypal`` está lá, mas quem
  controla o endereço é ``conta-verificada.test``;
* **imitação visual**: ``paypa1``, ``rnicrosoft`` (``rn`` parece ``m``),
  ``micr<U+043E>soft`` com um "o" cirílico. Comparamos um *esqueleto* do rótulo, com
  esses truques desfeitos, contra a palavra-chave da marca;
* **erro de digitação proposital**: ``bradesko``. É a distância de edição
  (Damerau-Levenshtein: inserção, remoção, troca ou inversão de duas letras
  vizinhas) até a palavra-chave.

Para não gerar alarme falso:

* palavras-chave com menos de 4 letras não são comparadas;
* a distância de edição só vale para palavras-chave com 6 letras ou mais
  (com 5, ``caixa`` e ``baixa`` ficariam a 1 de distância), com limite 1, ou
  2 a partir de 10 letras;
* marcas cujo nome é palavra comum em português (``correios``) têm a
  distância desligada (``"fuzzy": false``), e só o esqueleto vale.
"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from enum import StrEnum
from functools import cache
from importlib import resources
from pathlib import Path

MIN_KEYWORD = 4
MIN_FUZZY_KEYWORD = 6
LONG_KEYWORD = 10  # a partir daqui, aceita distância 2

# Letras de outros alfabetos que parecem latinas (lista curta das mais usadas
# em ataques de homógrafo). Montada com code points para que o código-fonte
# não tenha caracteres ambíguos.
_CONFUSABLES = {
    0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0443: "y",
    0x0445: "x", 0x0456: "i", 0x0458: "j", 0x0455: "s", 0x0501: "d", 0x04BB: "h",
    0x051B: "q", 0x051D: "w", 0x0432: "b",  # cirílico
    0x03B1: "a", 0x03BF: "o", 0x03C1: "p", 0x03BD: "v", 0x03C5: "u", 0x03B9: "i",
    0x03BA: "k", 0x03C4: "t",  # grego
    0x0261: "g", 0x0131: "i", 0x0269: "i",  # latim estendido
}  # fmt: skip
_LEET = str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})
_DIGRAPHS = (("rn", "m"), ("vv", "w"))


class MatchKind(StrEnum):
    EXACT = "exact"  # rótulo igual à palavra-chave, fora do domínio oficial
    LOOKALIKE = "lookalike"  # rótulo parecido com a palavra-chave


@dataclass(frozen=True, slots=True)
class Brand:
    name: str
    domains: tuple[str, ...]
    keywords: tuple[str, ...]
    fuzzy: bool = True

    def owns(self, host: str) -> bool:
        """O host é um domínio oficial da marca, ou subdomínio de um."""
        return any(host == d or host.endswith("." + d) for d in self.domains)

    @property
    def main_domain(self) -> str:
        return self.domains[0]


@dataclass(frozen=True, slots=True)
class BrandMatch:
    brand: Brand
    kind: MatchKind
    label: str  # o rótulo do host que casou


def _strip_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def normalize_words(text: str) -> list[str]:
    """``"Itaú Unibanco"`` -> ``["itau", "unibanco"]``."""
    text = _strip_accents(unicodedata.normalize("NFKC", text).casefold())
    words, current = [], []
    for ch in text:
        if ch.isascii() and ch.isalnum():
            current.append(ch)
        elif current:
            words.append("".join(current))
            current = []
    if current:
        words.append("".join(current))
    return words


def skeletons(label: str) -> set[str]:
    """Formas "desmascaradas" de um rótulo, para comparar com palavras-chave.

    ``paypa1`` -> {``paypal``, ``paypai``}: o ``1`` pode estar no lugar de
    ``l`` ou de ``i``, então as duas versões são testadas.
    """
    text = unicodedata.normalize("NFKC", label).casefold()
    text = "".join(_CONFUSABLES.get(ord(ch), ch) for ch in text)
    text = _strip_accents(text).translate(_LEET)
    for digraph, replacement in _DIGRAPHS:
        text = text.replace(digraph, replacement)
    return {text.replace("1", "l"), text.replace("1", "i")}


def edit_distance(a: str, b: str, limit: int) -> int:
    """Damerau-Levenshtein (versão "optimal string alignment"), com corte.

    Para assim que a distância passa de ``limit``: só queremos saber se
    é pequena, e assim um rótulo enorme não custa caro.
    """
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def host_labels(host: str, registrable: str) -> list[str]:
    """Rótulos de um host que podem carregar uma marca, sem o sufixo público.

    ``login.paypal.com.verificar.example.net`` -> rótulos do subdomínio mais
    o nome registrado (``example``). Rótulos com hífen também entram
    quebrados e juntos: ``pay-pal`` dá ``pay``, ``pal`` e ``paypal``.
    """
    name = registrable.split(".")[0] if registrable else ""
    sub = host[: -len(registrable)].rstrip(".") if registrable and host != registrable else ""
    labels = [*(lb for lb in sub.split(".") if lb), name] if name else host.split(".")
    out: list[str] = []
    for label in labels:
        out.append(label)
        if "-" in label:
            out.extend(part for part in label.split("-") if part)
            out.append(label.replace("-", ""))
    return out


def match_label(label: str, brand: Brand) -> MatchKind | None:
    if len(label) < MIN_KEYWORD:
        return None
    shapes = skeletons(label)
    for keyword in brand.keywords:
        if len(keyword) < MIN_KEYWORD:
            continue
        if label == keyword:
            return MatchKind.EXACT
        if keyword in shapes:
            return MatchKind.LOOKALIKE
        if brand.fuzzy and len(keyword) >= MIN_FUZZY_KEYWORD:
            limit = 2 if len(keyword) >= LONG_KEYWORD else 1
            if any(edit_distance(shape, keyword, limit) <= limit for shape in shapes):
                return MatchKind.LOOKALIKE
    return None


def match_host(host: str, registrable: str, brands: tuple[Brand, ...]) -> list[BrandMatch]:
    """Marcas que o host usa sem ser delas. Uma entrada por marca."""
    matches: list[BrandMatch] = []
    labels = host_labels(host, registrable)
    for brand in brands:
        if brand.owns(host):
            continue
        best: BrandMatch | None = None
        for label in labels:
            kind = match_label(label, brand)
            if kind is MatchKind.LOOKALIKE:
                best = BrandMatch(brand, kind, label)
                break  # imitação pesa mais que o nome exato
            if kind is MatchKind.EXACT and best is None:
                best = BrandMatch(brand, kind, label)
        if best is not None:
            matches.append(best)
    return matches


def match_display_name(display_name: str, brands: tuple[Brand, ...]) -> list[Brand]:
    """Marcas citadas no nome de exibição (``"Equipe PayPal"``, ``"Banco do Brasil"``).

    Compara palavras inteiras e sequências de palavras juntas: ``Banco do
    Brasil`` casa com ``bancodobrasil``, mas ``Pineapple`` não casa com
    ``apple``. Nome de exibição é texto livre, e ``Caixa de Entrada`` ainda
    casaria com Caixa. Por isso este sinal pesa menos que um domínio
    imitando a marca, e só conta quando o remetente não vem de um domínio
    oficial dela.
    """
    words = normalize_words(display_name)
    phrases: set[str] = set()
    for i in range(len(words)):
        joined = ""
        for word in words[i:]:
            joined += word
            phrases.add(joined)
            if len(joined) > 30:
                break
    found = []
    for brand in brands:
        keys = {*brand.keywords, "".join(normalize_words(brand.name))}
        if any(len(key) >= MIN_KEYWORD and key in phrases for key in keys):
            found.append(brand)
    return found


# --------------------------------------------------------------------- #
# Carregamento dos arquivos de dados


def _brand_from_dict(raw: dict[str, object]) -> Brand:
    name = raw.get("name")
    domains = raw.get("domains")
    keywords = raw.get("keywords")
    if not isinstance(name, str) or not isinstance(domains, list) or not domains:
        raise ValueError(f"marca inválida (precisa de 'name' e 'domains'): {raw!r}")
    if not isinstance(keywords, list):
        keywords = normalize_words(name)
    return Brand(
        name=name,
        domains=tuple(str(d).lower().strip(".") for d in domains),
        keywords=tuple("".join(normalize_words(str(k))) for k in keywords),
        fuzzy=bool(raw.get("fuzzy", True)),
    )


def parse_brands(text: str) -> tuple[Brand, ...]:
    """Lê o JSON de marcas. Levanta ``ValueError`` com mensagem clara."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON inválido na lista de marcas: {exc}") from exc
    items = data.get("brands") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError('a lista de marcas precisa ser {"brands": [...]} ou uma lista')
    return tuple(_brand_from_dict(item) for item in items if isinstance(item, dict))


@cache
def default_brands() -> tuple[Brand, ...]:
    text = resources.files(__package__).joinpath("data/brands.json").read_text("utf-8")
    return parse_brands(text)


def load_brands(extra: Path | None = None) -> tuple[Brand, ...]:
    """Marcas padrão, mais as de ``extra`` (``--brands``), se houver."""
    brands = default_brands()
    if extra is None:
        return brands
    return brands + parse_brands(extra.read_text(encoding="utf-8"))


@cache
def load_word_list(name: str) -> frozenset[str]:
    """Lê ``data/<name>``: um item por linha, ``#`` é comentário."""
    text = resources.files(__package__).joinpath(f"data/{name}").read_text("utf-8")
    items = (line.split("#", 1)[0].strip().lower() for line in text.splitlines())
    return frozenset(item for item in items if item)
