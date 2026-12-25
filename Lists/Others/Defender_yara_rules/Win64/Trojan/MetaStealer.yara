rule Trojan_Win64_MetaStealer_2147985351_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/MetaStealer!atmn"
        threat_id = "2147985351"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "MetaStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "pid=%lu arch=%s inmem=%d url=%ls" ascii //weight: 3
        $x_3_2 = "machine=0x%04x %s dll=%d net=%d" ascii //weight: 3
        $x_3_3 = "drop+spawn (arch %s)" ascii //weight: 3
        $x_1_4 = "CF_PAYLOAD_URL" wide //weight: 1
        $x_1_5 = "CF_IMPLANT_ID" wide //weight: 1
        $x_1_6 = "CF_INMEMORY" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

