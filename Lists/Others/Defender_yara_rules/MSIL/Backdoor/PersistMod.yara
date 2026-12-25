rule Backdoor_MSIL_PersistMod_A_2147985282_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:MSIL/PersistMod.A"
        threat_id = "2147985282"
        type = "Backdoor"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PersistMod"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0c 08 17 6f ?? ?? ?? ?? 08 16 6f ?? ?? ?? ?? 08 28 ?? ?? ?? ?? 0d 09 6f ?? ?? ?? ?? 6f ?? ?? ?? ?? 13}  //weight: 6, accuracy: Low
        $x_3_2 = {13 05 11 05 11 04 6f ?? ?? ?? ?? 11 05 6f ?? ?? ?? ?? 2a}  //weight: 3, accuracy: Low
        $x_3_3 = "X-Persist-Key" wide //weight: 3
        $x_3_4 = "X-Persist-Cmd" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*))) or
            ((1 of ($x_6_*) and 1 of ($x_3_*))) or
            (all of ($x*))
        )
}

