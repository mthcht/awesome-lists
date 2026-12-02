rule Trojan_Linux_EasyShell_MK_2147983210_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/EasyShell.MK!MTB"
        threat_id = "2147983210"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "EasyShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "crates/easyshell-http-beacon-implant/src/http_runtime.rs" ascii //weight: 10
        $x_5_2 = "impl-core/src/screenshot_sidecar.rs" ascii //weight: 5
        $x_3_3 = "crates/impl-core/src/sandbox_user.rs" ascii //weight: 3
        $x_2_4 = {18 5b 21 5d 20 4e 6f 20 61 63 74 69 76 65 20 64 6f 77 6e 6c 6f 61 64 3a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

