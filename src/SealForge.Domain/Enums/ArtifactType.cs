namespace SealForge.Domain.Enums;

[Flags]
public enum ArtifactType
{
    Exe = 1,
    Dll = 2,
    Msi = 4,
    Nupkg = 8,
    Vsto = 16
}
