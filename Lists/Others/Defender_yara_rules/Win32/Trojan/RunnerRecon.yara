rule Trojan_Win32_RunnerRecon_A_2147984982_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/RunnerRecon.A!MTB"
        threat_id = "2147984982"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "RunnerRecon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "powershell" wide //weight: 1
        $x_1_2 = "ReadAllBytes" wide //weight: 1
        $n_10_3 = "claude" wide //weight: -10
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (all of ($x*))
}

