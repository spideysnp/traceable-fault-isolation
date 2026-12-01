import hashlib

from tfi import config
from tfi.skill import TOKEN_BUDGET, build_system_prompt, build_user_prompt, load_skill

SKILL_DIR = config.repo_root() / "skills" / config.SKILL_NAME


def test_repo_skill_is_valid_and_within_budget():
    skill = load_skill(SKILL_DIR)
    assert skill.valid, skill.errors
    assert skill.name == config.SKILL_NAME == SKILL_DIR.name
    assert skill.version == "1.0"
    assert skill.license == "MIT"
    assert skill.approx_tokens < TOKEN_BUDGET
    assert skill.sha256 == hashlib.sha256((SKILL_DIR / "SKILL.md").read_bytes()).hexdigest()


def test_skill_lists_every_label():
    body = load_skill(SKILL_DIR).body
    for label in config.ANSWER_LABELS:
        assert f"`{label}`" in body, label


def test_mismatched_name_fails_validation(tmp_path):
    bad = tmp_path / "wrong-folder"
    bad.mkdir()
    (bad / "SKILL.md").write_text("---\nname: network-fault-isolation\ndescription: x\n---\nbody\n")
    skill = load_skill(bad)
    assert not skill.valid
    assert any("must match" in error for error in skill.errors)


def test_system_prompt_carries_the_skill_body():
    skill = load_skill(SKILL_DIR)
    prompt = build_system_prompt(skill)
    assert f'<skill name="{skill.name}" version="1.0">' in prompt
    assert skill.body in prompt
    assert "submit_diagnosis" in prompt
    assert build_system_prompt(None).count("<skill") == 0


def test_user_prompt_stays_neutral():
    prompt = build_user_prompt("http://web.tfi.test/")
    assert "http://web.tfi.test/" in prompt
    for label in config.ANSWER_LABELS:
        assert label not in prompt


ARCHIVE = config.repo_root() / "skills" / "archive" / "v0.1" / config.SKILL_NAME


def test_archived_milestone_2_skill_still_loads_with_the_recorded_hash():
    skill = load_skill(ARCHIVE)
    assert skill.valid and skill.version == "0.1"
    # The Milestone 2 run records carry 1c0b76d91c5a. The author line later left the
    # frontmatter, so the file hash changed; the Skill body stays byte identical.
    assert skill.sha256 == "e214b19bacbdc3f68bdb2ebf3925e2b431933a5ad6c8854d955e21423dc28d1b"


def test_skill_v1_names_every_tool_of_the_full_toolset():
    body = load_skill(SKILL_DIR).body
    for tool in config.TOOLSETS["full"]:
        assert f"`{tool}`" in body, tool
    assert config.LAB_RESOLVER in body
