rule Trojan_Win64_DocumentedFinding_A_2147985701_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DocumentedFinding.A"
        threat_id = "2147985701"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DocumentedFinding"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Acrobat\\Installers\\ShowAppPickerForPDF\\Release_x64\\ShowAppPickerForPDF.pdb" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

