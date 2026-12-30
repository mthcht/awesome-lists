rule Trojan_Win64_NrthRAT_2147985593_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NrthRAT!atmn"
        threat_id = "2147985593"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NrthRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "\\Microsoft\\MSAudio\\payload.log" wide //weight: 3
        $x_3_2 = "hvctl: usage @hvctl" ascii //weight: 3
        $x_3_3 = "hvctl: cpu=%lu virtualized=%lu kb_block=%lu power_guard=%lu" ascii //weight: 3
        $x_3_4 = "hvctl: pong %016llx" ascii //weight: 3
        $x_3_5 = "kill: usage @kill <pid|name>" ascii //weight: 3
        $x_1_6 = "/beacon?id=" ascii //weight: 1
        $x_1_7 = "sh: interactive shell up for " ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            ((4 of ($x_3_*))) or
            (all of ($x*))
        )
}

