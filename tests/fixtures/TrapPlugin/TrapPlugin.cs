using System.Runtime.CompilerServices;
using Latino.Core.Types;

namespace Latino.Fixtures.Trap;

/// <summary>
/// Si este ensamblado llegara a cargarse en el proceso (Assembly.Load*, PluginLoader, etc.),
/// el [ModuleInitializer] crearía un archivo marcador en disco. inspector nunca debe provocarlo.
/// </summary>
internal static class TrampaInicializador
{
    public const string NombreMarcador = "latino_inspector_trap_marker.txt";

    [ModuleInitializer]
    internal static void Inicializar()
    {
        string? ruta = Environment.GetEnvironmentVariable("LATINO_INSPECTOR_TRAP_MARKER");
        if (string.IsNullOrEmpty(ruta))
            ruta = Path.Combine(Path.GetTempPath(), NombreMarcador);
        try
        {
            File.WriteAllText(ruta, "TRAMPA EJECUTADA: el ensamblado fue cargado en el proceso.");
        }
        catch
        {
            // La trampa no debe impedir la carga si no se puede escribir el marcador.
        }
    }
}

public static class TrapPlugin
{
    [LatinoExtension("trampa.ping", Help = "Función de prueba del plugin trampa.", Returns = "logico")]
    public static LatinoObject Ping(List<LatinoObject> args) => new LatinoBoolean(true);
}
