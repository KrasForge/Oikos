"""Part of netcup-career.nix: the agent with the configuration of the worker, with a scripted model instead of a real one.
Its browser is the real one. The VM has no internet, so what the agent gets to see is that the page cannot be reached."""

import asyncio
import json
import os
import tempfile
from pathlib import Path

from praxis_harness.model import ModelTurn, ScriptedModel, ToolCall
from techne.browser_cell import agent
from techne.browser_cell.cell import Store


async def main() -> None:
    assert os.environ["TECHNE_CAREER_MODEL_KEY"], "the setup has not stored the key"
    with tempfile.TemporaryDirectory() as directory:
        job = Path(directory)
        bundle = {"schema": "aristoteles.career.bundle-v1", "vacancy": {"apply_url": "https://jobs.ashbyhq.com/x/1"}, "screening_answers": []}
        (job / "run.json").write_text('{"run_id": "vm-agent"}')
        (job / "career.bundle-v1.json").write_text(json.dumps(bundle))
        for name in ("cv.pdf", "cover_letter.pdf"):
            (job / name).write_bytes(b"%PDF-")
        look = ToolCall("1", "invoke_capability", {"server": "browser", "tool": "observe_form", "arguments": {}})
        usage = {"input_tokens": 1, "output_tokens": 1}
        result = json.dumps({"run_id": "vm-agent", "status": "needs_human_input", "wizard_steps": 0, "unresolved_human_questions": 0})
        model = ScriptedModel([ModelTurn(tool_calls=(look,), usage=usage), ModelTurn(text=result, usage=usage)])
        code, said = await agent.run("stage", job, Store(job / "store"), models=lambda _: model)
        seen = json.dumps(model.calls)
        assert "page_unreachable" in seen, (said, seen[-1500:])
        assert code == 3 and "ada@example.org" not in seen


asyncio.run(main())
