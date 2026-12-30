using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using Latino.Core.Runtime;
using Latino.Core.Types;

namespace Latino.Fixtures.Sample;

/// <summary>
/// Tercera versión del fixture (misma identidad base SamplePlugin, versión 1.2.0).
/// Respecto a v1.1.0: solo agrega demo.otra y cambia la ayuda de demo.nuloExplicito (no rompe).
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
        Args = "a, b, c",
        Help = "Suma dos números.",
        Returns = "decimal")]
    public static LatinoObject Sumar(Interpreter interp, List<LatinoObject> args)
    {
        double a = args.Count > 0 && args[0] is LatinoNumber na ? na.Value : 0;
        double b = args.Count > 1 && args[1] is LatinoNumber nb ? nb.Value : 0;
        return new LatinoNumber(a + b);
    }

    [LatinoExtension("demo.sinRetorno",
        Help = "Función sin Returns declarado (ayuda actualizada).")]
    public static LatinoObject SinRetorno(List<LatinoObject> args) => LatinoNull.Instance;

    [LatinoExtension("demo.nuloExplicito",
        Args = "x",
        Help = "Acepta 'a | b' o 'c | d' como alternativas (ayuda ampliada).",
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

    [LatinoExtension("demo.generico",
        Help = "Método genérico abierto: debe ignorarse.",
        Returns = "nulo")]
    public static LatinoObject Generico<T>(List<LatinoObject> args) => LatinoNull.Instance;

    [LatinoExtension("demo.privada",
        Help = "Método privado: debe ignorarse.",
        Returns = "nulo")]
    private static LatinoObject Privada(List<LatinoObject> args) => LatinoNull.Instance;

    [LatinoExtension("demo.malaFirma",
        Help = "Firma inválida: debe ignorarse.",
        Returns = "nulo")]
    public static LatinoObject MalaFirma(int x) => LatinoNull.Instance;

    [LatinoExtension("demo.nueva",
        Args = "texto",
        Help = "Función agregada en la versión 1.1.0.",
        Returns = "cadena")]
    public static LatinoObject Nueva(List<LatinoObject> args) =>
        new LatinoString(args.Count > 0 ? args[0].ToString() : "");

    [LatinoExtension("demo.otra",
        Help = "Función agregada en la versión 1.2.0.",
        Returns = "logico")]
    public static LatinoObject Otra(List<LatinoObject> args) => new LatinoBoolean(true);
}
