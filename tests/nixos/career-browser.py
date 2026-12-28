"""Part of netcup-career.nix: the browser of the cell with the environment of the worker, on a page without a site."""

import asyncio
import os
from pathlib import Path

from techne.browser_cell import modulo
from techne.browser_cell.cell import BrowserCell, Job, Store
from techne.browser_cell.config import private


async def main() -> None:
    bundle = {"schema": "aristoteles.career.bundle-v1", "vacancy": {"apply_url": "https://jobs.ashbyhq.com/x/1"}, "screening_answers": []}
    job = Job("vm", bundle, {"email": "ada@example.org"}, b"%PDF-", b"%PDF-")
    async with BrowserCell(job, store=Store(Path("/tmp/store")), state_key=private(os.environ, "TECHNE_CAREER_STATE_KEY_FILE"),
                           chromium=Path(os.environ["TECHNE_CHROMIUM"])) as cell:
        await cell.page.set_content("<span id=a style='font:40px sans-serif'>iiii</span><br><span id=b style='font:40px sans-serif'>WWWW</span>")
        narrow, wide = [await cell.page.evaluate(f"{i}.getBoundingClientRect().width") for i in "ab"]
        assert 0 < narrow < wide, (narrow, wide)
        assert len(await cell.page.screenshot()) > 1000
    await modulo.tell({"event": "takeover_done", "run_id": "vm"})


asyncio.run(main())
