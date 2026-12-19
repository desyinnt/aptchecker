from aptchecker.tools.solidity import (SoliditySource, mask_comments_and_strings, normalize_function_name,
                                      resolve_solc_version)


def test_functions_and_lines(wallet_path):
    src = SoliditySource.from_file(wallet_path)
    names = [f.name for f in src.functions]
    assert names == ["initWallet", "deposit", "withdraw", "migrateTo"]
    withdraw = src.find_functions("withdraw")[0]
    assert (withdraw.start_line, withdraw.end_line) == (20, 24)
    assert "msg.sender.transfer(amount);" in withdraw.source
    assert withdraw.visibility == "public"
    assert src.function_at_line(22).name == "withdraw"


def test_comments_strings_modifiers_and_legacy_constructor(token_path):
    src = SoliditySource.from_file(token_path)
    assert [c.name for c in src.contracts] == ["Owned", "Token"]
    assert src.contracts[1].bases == ["Owned"]
    by_name = {f.name: f for f in src.functions}
    assert "foo" not in by_name  # inside a comment
    assert by_name["Owned"].kind == "legacy_constructor"
    assert by_name["onlyOwner"].kind == "modifier"
    assert by_name["mint"].modifiers == ["onlyOwner"]
    assert by_name["mint"].visibility == "external"
    assert by_name["fallback"].kind == "fallback" and by_name["fallback"].payable
    assert by_name["batchTransfer"].end_line == 24


def test_mask_keeps_offsets():
    text = 'a // c {\nb "x{y" /* z\n } */ c'
    masked = mask_comments_and_strings(text)
    assert len(masked) == len(text)
    assert masked.count("\n") == text.count("\n")
    assert "{" not in masked and "}" not in masked


def test_pragma_resolution():
    assert resolve_solc_version("^0.4.24") == "0.4.26"
    assert resolve_solc_version("0.4.24") == "0.4.24"
    assert resolve_solc_version(">=0.4.22 <0.6.0") == "0.5.17"
    assert resolve_solc_version(">=0.5.0") == "0.5.17"
    assert resolve_solc_version("~0.6.2") == "0.6.12"
    assert resolve_solc_version(None) is None


def test_normalize_function_name():
    assert normalize_function_name("Token.transfer(address,uint256)") == "transfer"
    assert normalize_function_name("function batchTransfer") == "batchtransfer"
