namespace FixtureTercero;

/// <summary>
/// Ensamblado auxiliar de terceros (sin referencia a Latino.Core) usado para comprobar
/// que inspector.referencias() clasifica las referencias externas como "tercero".
/// </summary>
public static class Saludo
{
    // Propiedad (no const) para forzar una AssemblyRef real hacia FixtureTercero.
    public static string Texto => "referencia-externa";
}
