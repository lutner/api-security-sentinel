"use strict";

const numeric = /^-?\d[\d,]*(?:\.\d+)?%?$/;
const collator = new Intl.Collator("en", { numeric: true });

function compareValues(first, second, direction) {
    if (first === "N/A" || second === "N/A") {
        return Number(first === "N/A") - Number(second === "N/A");
    }
    const compare = numeric.test(first) && numeric.test(second)
        ? parseFloat(first.replaceAll(",", "")) - parseFloat(second.replaceAll(",", ""))
        : collator.compare(first, second);
    return direction * compare;
}

for (const block of document.querySelectorAll("[data-interactive]")) {
    const filter = block.querySelector("input");
    const count = block.querySelector(".row-count");
    const table = block.querySelector("table");
    const body = table.tBodies[0];
    const records = Array.from(body.rows).filter(row => row.cells[0].colSpan === 1);
    if (!records.length) continue;

    const headers = Array.from(table.tHead.rows[0].cells);
    headers.forEach((header, index) => {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = header.textContent;
        const arrow = document.createElement("span");
        arrow.className = "sort-icon";
        arrow.setAttribute("aria-hidden", "true");
        arrow.textContent = "↕";
        button.append(arrow);
        header.replaceChildren(button);

        button.addEventListener("click", () => {
            const ascending = header.getAttribute("aria-sort") !== "ascending";
            for (const cell of headers) {
                cell.removeAttribute("aria-sort");
                cell.querySelector(".sort-icon").textContent = "↕";
            }
            header.setAttribute("aria-sort", ascending ? "ascending" : "descending");
            arrow.textContent = ascending ? "↑" : "↓";
            records.sort((a, b) => compareValues(
                a.cells[index].textContent.trim(), b.cells[index].textContent.trim(), ascending ? 1 : -1,
            ));
            body.append(...records);
        });
    });

    function applyFilter() {
        const terms = filter.value.toLowerCase().trim().split(/\s+/);
        let visible = 0;
        for (const row of records) {
            const text = Array.from(row.cells, cell => cell.textContent).join(" ").toLowerCase();
            row.hidden = !terms.every(term => text.includes(term));
            visible += Number(!row.hidden);
        }
        count.textContent = `${visible} of ${records.length} rows`;
    }
    filter.addEventListener("input", applyFilter);
    filter.parentElement.hidden = false;
    count.hidden = false;
    applyFilter();
}
