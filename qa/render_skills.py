"""Rewrite the committed skills.sh copies in skills/ from the sources in src/ossiq/data/skills/.

`npx skills add` reads skills/ straight from the repo, so the copies are committed, run a bare `ossiq`,
and a test checks they equal this render. Run it with `just skills-render` after any change to a skill.
"""

from pathlib import Path

from ossiq.commands.install import SKILLS_SH_NOTE, render_skills, write_skills

write_skills(Path(__file__).resolve().parent.parent / "skills", render_skills("ossiq", SKILLS_SH_NOTE))
