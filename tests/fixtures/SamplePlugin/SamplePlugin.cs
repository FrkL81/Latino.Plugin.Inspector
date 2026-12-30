using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using Latino.Core.Runtime;
using Latino.Core.Types;

namespace Latino.Fixtures.Sample;

/// <summary>
/// Fixture de plugin válido: funciones globales y de módulo, clase interna, Returns omitido
/// frente a Returns = "nulo" explícito, Args/Help, método genérico abierto (se ignora),
/// referencias a capacidades de las 6 categorías y un P/Invoke real.
/// </summary>
public static class SamplePlugin
{
    [LatinoExtension("saludo",
        Args = "nombre",
        Help = "Saluda a la persona indicada.",
        Returns = "cadena")]
    public static LatinoObject Saludo(List<LatinoObject> args)
    {
        string nombre = args.Count > 0 ? args[0].ToString() : "mundo";
        return new LatinoString($"Hola, {nombre}. {FixtureTercero.Saludo.Texto}");
    }

    [LatinoExtension("demo.sumar",
        Args = "a, b",
        Help = "Suma dos números.",
        Returns = "decimal")]
    public static LatinoObject Sumar(Interpreter interp, List<LatinoObject> args)
    {
        double a = args.Count > 0 && args[0] is LatinoNumber na ? na.Value : 0;
        double b = args.Count > 1 && args[1] is LatinoNumber nb ? nb.Value : 0;
        return new LatinoNumber(a + b);
    }

    [LatinoExtension("demo.sinRetorno",
        Help = "Función sin Returns declarado.")]
    public static LatinoObject SinRetorno(List<LatinoObject> args) => LatinoNull.Instance;

    [LatinoExtension("demo.nuloExplicito",
        Args = "x",
        Help = "Acepta 'a | b' como alternativas.",
        Returns = "nulo")]
    public static LatinoObject NuloExplicito(List<LatinoObject> args) => LatinoNull.Instance;

    [DllImport("kernel32.dll", EntryPoint = "GetCurrentProcessId", SetLastError = true)]
    private static extern uint GetCurrentProcessId();

    [LatinoExtension("demo.simular",
        Args = "",
        Help = "Referencia red, archivos, procesos, entorno, carga dinámica y P/Invoke (no se ejecuta en pruebas).",
        Returns = "logico")]
    public static LatinoObject Simular(List<LatinoObject> args)
    {
        if (args.Count > 0 && args[0] is LatinoString s && s.Value == "__ejecutar__")
        {
            var psi = new ProcessStartInfo("cmd.exe");
            using var proceso = Process.Start(psi);
            string texto = File.ReadAllText("archivo.txt");
            string? variable = Environment.GetEnvironmentVariable("PATH");
            Type? tipo = Type.GetType("System.String");
            object? instancia = Activator.CreateInstance(typeof(object));
            Assembly ensamblado = Assembly.Load("System.Runtime");
            using var cliente = new HttpClient();
            uint pid = GetCurrentProcessId();
            return new LatinoString($"{proceso}{texto}{variable}{tipo}{instancia}{ensamblado}{cliente}{pid}");
        }
        return new LatinoBoolean(true);
    }

    // Debe ignorarse: método genérico abierto (tiene parámetros genéricos propios).
    [LatinoExtension("demo.generico",
        Help = "Método genérico abierto: debe ignorarse.",
        Returns = "nulo")]
    public static LatinoObject Generico<T>(List<LatinoObject> args) => LatinoNull.Instance;

    // Debe ignorarse: método privado (PluginLoader exige Public | Static).
    [LatinoExtension("demo.privada",
        Help = "Método privado: debe ignorarse.",
        Returns = "nulo")]
    private static LatinoObject Privada(List<LatinoObject> args) => LatinoNull.Instance;

    // Debe ignorarse: firma inválida (no recibe List<LatinoObject> ni (Interpreter, List<LatinoObject>)).
    [LatinoExtension("demo.malaFirma",
        Help = "Firma inválida: debe ignorarse.",
        Returns = "nulo")]
    public static LatinoObject MalaFirma(int x) => LatinoNull.Instance;
}

internal static class FuncionesInternas
{
    [LatinoExtension("demo.oculta",
        Help = "Función pública dentro de una clase interna.",
        Returns = "logico")]
    public static LatinoObject Oculta(List<LatinoObject> args) => new LatinoBoolean(true);
}
