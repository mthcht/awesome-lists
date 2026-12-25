rule Trojan_Win32_EpsteinClient_2147985323_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/EpsteinClient!atmn"
        threat_id = "2147985323"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "EpsteinClient"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "epstein-client" ascii //weight: 1
        $x_1_2 = "/home/mypc/Documents/go/go/src/internal/runtime/exithook/hooks.go" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

