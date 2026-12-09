function autoAggregateTable(table) {
    const tbody = table.tBodies[0];
    const rows = tbody.rows;
    if (rows.length <= 1) return;

    const colCount = rows[0].cells.length;

    for (let colIdx = 0; colIdx < colCount; colIdx++) {
        let mainCell = null;
        let rowspan = 1;

        for (let i = 0; i < rows.length; i++) {
            const currentCell = rows[i].cells[colIdx];
            if (!currentCell) continue;

            if (!mainCell || currentCell.innerHTML.trim() !== mainCell.innerHTML.trim()) {
                if (rowspan > 1) mainCell.rowSpan = rowspan;
                mainCell = currentCell;
                rowspan = 1;
            } else {
                currentCell.style.display = 'none';
                rowspan++;
            }
        }

        if (rowspan > 1 && mainCell) mainCell.rowSpan = rowspan;
    }
}

function initTooltips() {
    document.querySelectorAll('.has-tooltip').forEach(el => {
        const tip = el.querySelector('.tooltip-content');
        if (!tip) return;
        el.addEventListener('mouseenter', () => {
            const rect = el.getBoundingClientRect();
            tip.style.top = (rect.bottom + 4) + 'px';
            tip.style.left = rect.left + 'px';
            tip.style.display = 'block';
        });
        el.addEventListener('mouseleave', () => {
            tip.style.display = 'none';
        });
    });
}

function initLightbox() {
    const overlay = document.createElement('div');
    overlay.id = 'tv-lightbox';
    overlay.style.cssText = 'display:none;position:fixed;inset:0;background:rgba(0,0,0,.85);z-index:9999;align-items:center;justify-content:center;';

    const img = document.createElement('img');
    img.style.cssText = 'max-width:92vw;max-height:92vh;object-fit:contain;border-radius:4px;';

    const btn = (label, side) => {
        const b = document.createElement('button');
        b.textContent = label;
        b.style.cssText = `position:absolute;top:50%;${side}:16px;transform:translateY(-50%);` +
            'background:rgba(255,255,255,.15);border:none;color:#fff;font-size:2rem;' +
            'padding:8px 14px;cursor:pointer;border-radius:4px;line-height:1;';
        return b;
    };
    const prev = btn('‹', 'left');
    const next = btn('›', 'right');
    const close = btn('✕', 'right');
    close.style.cssText += 'top:12px;transform:none;font-size:1.4rem;';

    overlay.append(prev, img, next, close);
    document.body.appendChild(overlay);

    let images = [];
    let cur = 0;

    const show = i => {
        cur = (i + images.length) % images.length;
        img.src = images[cur].src;
        img.alt = images[cur].alt || '';
        overlay.style.display = 'flex';
        prev.style.display = images.length > 1 ? '' : 'none';
        next.style.display = images.length > 1 ? '' : 'none';
    };
    const hide = () => { overlay.style.display = 'none'; };

    prev.addEventListener('click', e => { e.stopPropagation(); show(cur - 1); });
    next.addEventListener('click', e => { e.stopPropagation(); show(cur + 1); });
    close.addEventListener('click', hide);
    overlay.addEventListener('click', e => { if (e.target === overlay) hide(); });

    document.addEventListener('keydown', e => {
        if (overlay.style.display === 'none') return;
        if (e.key === 'ArrowLeft')  show(cur - 1);
        if (e.key === 'ArrowRight') show(cur + 1);
        if (e.key === 'Escape')     hide();
    });

    // wire up all table images; group by nearest table
    document.querySelectorAll('table img').forEach(el => {
        el.style.cursor = 'zoom-in';
        el.addEventListener('click', () => {
            const table = el.closest('table');
            images = table ? Array.from(table.querySelectorAll('img')) : [el];
            show(images.indexOf(el));
        });
    });
}

document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("table.aggregate").forEach(autoAggregateTable);
    initTooltips();
    initLightbox();
});
