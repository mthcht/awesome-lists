rule Backdoor_Linux_MiniAgent_A_2147983554_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Linux/MiniAgent.A!AMTB"
        threat_id = "2147983554"
        type = "Backdoor"
        platform = "Linux: Linux platform"
        family = "MiniAgent"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "[mini] poll rc=%d resp=%zu popped=%d ts=%ld exch=%lds" ascii //weight: 2
        $x_2_2 = "[mini] exit-flush body=%zu" ascii //weight: 2
        $x_1_3 = "ok (%lld bytes, %zu entries)" ascii //weight: 1
        $x_1_4 = "directory download not supported by the mini agent" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

