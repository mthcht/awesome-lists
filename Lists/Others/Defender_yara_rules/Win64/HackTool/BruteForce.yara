rule HackTool_Win64_BruteForce_NM_2147983653_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/BruteForce.NM!MTB"
        threat_id = "2147983653"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "BruteForce"
        severity = "High"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "brutespray -f scan" ascii //weight: 2
        $x_2_2 = "Starting bruteforce attack" ascii //weight: 2
        $x_2_3 = "Brutespray NetExec Commands" ascii //weight: 2
        $x_2_4 = "anti-brute-force detected, sleeping" ascii //weight: 2
        $x_2_5 = "Retrying %d missed credentials" ascii //weight: 2
        $x_1_6 = "expected user:pass" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

