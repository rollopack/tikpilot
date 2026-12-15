import json

from app.model_alias_data import display_name, load_aliases


def test_model_alias_data_merges_local_aliases_over_builtins(tmp_path):
    built_in = tmp_path / "built-in.json"
    local = tmp_path / "local.json"
    built_in.write_text(json.dumps({
        "models": [
            {"model": "RB53", "alias": "hAP ac"},
            {"model": "CHR QEMU", "alias": "CHR"},
        ],
    }), encoding="utf-8")
    local.write_text(json.dumps({
        "models": [
            {"model": "rb53", "alias": "Local hAP"},
            {"model": "Local board", "alias": "Friendly name"},
        ],
    }), encoding="utf-8")

    aliases = load_aliases(built_in, local)

    assert display_name("RB53", aliases) == "Local hAP"
    assert display_name("local board", aliases) == "Friendly name"
    assert display_name("CHR QEMU", aliases) == "CHR"
    assert display_name("Unknown board", aliases) == "Unknown board"
