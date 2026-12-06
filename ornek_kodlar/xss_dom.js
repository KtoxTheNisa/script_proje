export function renderSearchBanner(container, queryParam) {
    const rawTerm = decodeURIComponent(queryParam || "");
    container.innerHTML = `<div class="notice">Aranan kelime: <b>${rawTerm}</b></div>`;
}
