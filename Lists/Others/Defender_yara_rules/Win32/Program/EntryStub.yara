rule Program_Win32_EntryStub_A_501841_0
{
    meta:
        author = "defender2yara"
        detection_name = "Program:Win32/EntryStub.A"
        threat_id = "501841"
        type = "Program"
        platform = "Win32: Windows 32-bit platform"
        family = "EntryStub"
        severity = "High"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {55 8b ec 68 59 92 44 00 c3 80 3d e8 bd 45 00 00 66 83 3e 01 68 08 ed 0c 10 b8 10 09 d8 10}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

