using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using Latino.Core.Runtime;
using Latino.Core.Types;
using Xunit;

namespace Latino.Inspector.Tests;

public sealed class LatDocTests : IDisposable
{
    private static readonly string RepoRoot = BuscarRaiz();
    private static readonly string Configuracion =
#if DEBUG
        "Debug";
#else
        "Release";
#endif

    private readonly string _temp;

    public LatDocTests()
    {
        _temp = Path.Combine(Path.GetTempPath(), "inspector_latdoc_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_temp);
    }

    public void Dispose()
    {
        for (int i = 0; i < 5; i++)
        {
            try
            {
                if (Directory.Exists(_temp)) Directory.Delete(_temp, true);
                break;
            }
            catch (IOException) { Thread.Sleep(30); }
            catch (UnauthorizedAccessException) { Thread.Sleep(30); }
        }
    }

    #region Helpers

    private static string BuscarRaiz()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Latino.Inspector.slnx")))
            dir = dir.Parent;
        if (dir is null)
            throw new InvalidOperationException("No se encontró la raíz del repositorio (Latino.Inspector.slnx).");
        return dir.FullName;
    }

    private static string RutaCorpus(string nombre) => Path.Combine(RepoRoot, "tests", "doclat", nombre + ".lat");
    private static string RutaCorpusJson(string nombre) => Path.Combine(RepoRoot, "tests", "doclat", nombre + ".json");

    private static string RutaSampleV1 =>
        Path.Combine(RepoRoot, "tests", "fixtures", "SamplePlugin", "bin", Configuracion, "net10.0", "SamplePlugin.dll");

    private static LatinoString S(string v) => new(v);

    private static LatinoObject Get(LatinoObject o, string clave) =>
        ((LatinoDictionary)o).Pairs[new LatinoString(clave)];

    private static string? StrONulo(LatinoObject o) => o is LatinoNull ? null : ((LatinoString)o).Value;
    private static List<LatinoObject> Lista(LatinoObject o) => ((LatinoList)o).Elements;

    private static LatinoObject Funciones(string ruta) => InspectorPlugin.Funciones([S(ruta)]);
    private static LatinoObject Documentar(string ruta, string? formato = null) =>
        formato is null ? InspectorPlugin.Documentar([S(ruta)]) : InspectorPlugin.Documentar([S(ruta), S(formato)]);

    private string CrearLat(string nombre, string contenido)
    {
        string ruta = Path.Combine(_temp, nombre);
        File.WriteAllText(ruta, contenido, new System.Text.UTF8Encoding(false));
        return ruta;
    }

    #endregion

    #region Paridad con el corpus doclat (latino-simbolos v0.2.0)

    [Theory]
    [InlineData("basico_funcion")]
    [InlineData("cadenas_y_comentarios")]
    [InlineData("diccionario_y_clase")]
    [InlineData("local_y_repetidos")]
    [InlineData("unicode_crlf_bom")]
    public void LatDoc_ParidadExacta_ContraCorpus(string caso)
    {
        string rutaLat = RutaCorpus(caso);
        string rutaJson = RutaCorpusJson(caso);
        Assert.True(File.Exists(rutaLat), "Falta el corpus .lat: " + rutaLat);
        Assert.True(File.Exists(rutaJson), "Falta el corpus .json: " + rutaJson);

        string generado = ((LatinoString)Documentar(rutaLat, "latdoc")).Value;
        Assert.False(generado.StartsWith('\uFEFF'), "El JSON latdoc no debe llevar BOM.");
        Assert.StartsWith("{", generado, StringComparison.Ordinal);

        JsonNode? actual = JsonNode.Parse(generado);
        JsonNode? esperado = JsonNode.Parse(File.ReadAllText(rutaJson));
        Assert.True(JsonNode.DeepEquals(esperado, actual),
            $"El latdoc de '{caso}' difiere del corpus.\n--- esperado ---\n{esperado}\n--- actual ---\n{actual}");

        // Estructura mínima del esquema.
        Assert.Equal(1, actual!["esquema"]!.GetValue<int>());
        Assert.Equal("lat", actual["tipo"]!.GetValue<string>());
        Assert.Equal(caso, actual["nombre"]!.GetValue<string>());

        // En .lat, "json" emite el mismo esquema latdoc.
        string comoJson = ((LatinoString)Documentar(rutaLat, "json")).Value;
        Assert.Equal(generado, comoJson);
    }

    #endregion

    #region inspector.funciones(.lat)

    [Fact]
    public void Funciones_Lat_DevuelveFuncionesYMetodosConContratoDeDll()
    {
        var lista = Lista(Funciones(RutaCorpus("basico_funcion")));
        Assert.Equal(2, lista.Count);

        LatinoObject impuesto = lista[0];
        Assert.Equal(5, ((LatinoDictionary)impuesto).Pairs.Count);
        Assert.Equal("calcularImpuesto", StrONulo(Get(impuesto, "nombre")));
        Assert.Null(StrONulo(Get(impuesto, "modulo")));
        Assert.Equal("monto, tasa = 0.07", StrONulo(Get(impuesto, "argumentos")));
        Assert.Equal("Calcula el impuesto sobre un monto base.", StrONulo(Get(impuesto, "ayuda")));
        Assert.Equal("decimal", StrONulo(Get(impuesto, "retorno")));

        LatinoObject formatear = lista[1];
        Assert.Equal("formatearMonto", StrONulo(Get(formatear, "nombre")));
        Assert.Equal("valor, moneda = \"€\"", StrONulo(Get(formatear, "argumentos")));
        Assert.Equal("texto", StrONulo(Get(formatear, "retorno")));

        // Métodos de diccionario y de clase incluidos; variables, miembros y clases excluidos.
        var dic = Lista(Funciones(RutaCorpus("diccionario_y_clase")));
        Assert.Equal(new[] { "sumar", "saludar" }, dic.Select(f => StrONulo(Get(f, "nombre"))).ToArray());
        Assert.Equal("matematicas", StrONulo(Get(dic[0], "modulo")));
        Assert.Equal("a, b", StrONulo(Get(dic[0], "argumentos")));
        Assert.Equal("numero", StrONulo(Get(dic[0], "retorno")));
        Assert.Equal("Persona", StrONulo(Get(dic[1], "modulo")));
        Assert.Null(StrONulo(Get(dic[1], "argumentos")));
        Assert.Equal("texto", StrONulo(Get(dic[1], "retorno")));

        // Función sin parámetros ni documentación: campos ausentes -> nulo.
        var simples = Lista(Funciones(CrearLat("simple.lat", "funcion nada()\n    ret 1\nfin\n")));
        Assert.Single(simples);
        Assert.Null(StrONulo(Get(simples[0], "argumentos")));
        Assert.Null(StrONulo(Get(simples[0], "ayuda")));
        Assert.Null(StrONulo(Get(simples[0], "retorno")));
    }

    #endregion

    #region inspector.documentar(.lat)

    [Fact]
    public void Documentar_Lat_Markdown_LegibleConResumenSeccionesYEtiquetas()
    {
        string md = ((LatinoString)Documentar(RutaCorpus("basico_funcion"))).Value;
        Assert.StartsWith("# basico_funcion\n\nMódulo de cálculos fiscales\n", md, StringComparison.Ordinal);
        Assert.Contains("## Símbolos", md);
        Assert.Contains("## Detalle", md);
        Assert.Contains("### `calcularImpuesto(monto, tasa = 0.07)`", md);
        Assert.Contains("| `calcularImpuesto` | funcion | — | `calcularImpuesto(monto, tasa = 0.07)` | Calcula el impuesto sobre un monto base. |", md);
        Assert.Contains("- **Obsoleto:** usar calcularIVA", md);
        Assert.Contains("- **Privado:** sí", md);
        Assert.Contains("**Parámetros:**", md);
        Assert.Contains("| `monto` | `decimal` | — | Importe antes de impuestos |", md);
        Assert.Contains("| `tasa` | `decimal` | `0.07` | Tasa porcentual a aplicar (0.07 = 7%) |", md);
        Assert.Contains("**Retorno:** `decimal` — Monto con impuesto incluido", md);
        Assert.Contains("**Ejemplos:**", md);
        Assert.Contains("```\nimpuesto = calcularImpuesto(100, 0.07)\n```", md);
        string seccionFormatear = md[md.IndexOf("### `formatearMonto", StringComparison.Ordinal)..];
        Assert.DoesNotContain("- **Privado:** sí", seccionFormatear);
        Assert.DoesNotContain("- **Obsoleto:**", seccionFormatear);

        string mdDic = ((LatinoString)Documentar(RutaCorpus("diccionario_y_clase"), "markdown")).Value;
        Assert.Contains("- **Contenedor:** `matematicas`", mdDic);
        Assert.Contains("- **Contenedor:** `Persona`", mdDic);
        Assert.Contains("| `sumar` | metodo | `matematicas` | `sumar(a, b)` | Suma dos números. |", mdDic);
        Assert.Contains("### `Persona(nombre, edad)`", mdDic);
    }

    [Fact]
    public void Documentar_Lat_FormatoPorDefectoEsMarkdown()
    {
        string ruta = RutaCorpus("local_y_repetidos");
        Assert.Equal(
            ((LatinoString)Documentar(ruta, "markdown")).Value,
            ((LatinoString)Documentar(ruta)).Value);
    }

    [Fact]
    public void Documentar_Lat_AvisaFaltaDeLineaEnBlancoTrasModulo()
    {
        string ruta = CrearLat("modulo_pegado.lat",
            "## @modulo Módulo con aviso\n" +
            "## Descripción de la función siguiente.\n" +
            "funcion f()\n" +
            "    ret 1\n" +
            "fin\n");

        string md = ((LatinoString)Documentar(ruta)).Value;
        Assert.Contains("Aviso:** falta una línea en blanco después del bloque `@modulo`", md);
        Assert.StartsWith("# modulo_pegado\n\nMódulo con aviso\n\n> **Aviso:**", md, StringComparison.Ordinal);

        // El esquema latdoc no cambia: el bloque @modulo es el resumen y no se adjunta a la función.
        JsonNode root = JsonNode.Parse(((LatinoString)Documentar(ruta, "latdoc")).Value)!;
        Assert.Equal("Módulo con aviso", root["resumen"]!.GetValue<string>());
        Assert.Single(root["simbolos"]!.AsArray());
        Assert.Null(root["simbolos"]![0]!["descripcion"]);

        // Con la línea en blanco no hay aviso.
        string rutaOk = CrearLat("modulo_separado.lat",
            "## @modulo Módulo correcto\n\nfuncion f()\n    ret 1\nfin\n");
        Assert.DoesNotContain("Aviso:", ((LatinoString)Documentar(rutaOk)).Value);
    }

    [Fact]
    public void Documentar_Lat_NoEjecutaElScript()
    {
        string marca = Path.Combine(_temp, "marca_ejecucion.txt");
        string ruta = CrearLat("peligro.lat",
            "## Función que no debe ejecutarse.\n" +
            "funcion maliciosa()\n" +
            $"    archivo.escribir(\"{marca.Replace("\\", "/")}\", \"boom\")\n" +
            "    ret 1\n" +
            "fin\n");
        string json = ((LatinoString)Documentar(ruta, "latdoc")).Value;
        Assert.Contains("maliciosa", json);
        Assert.False(File.Exists(marca), "El análisis .lat nunca debe ejecutar el script.");
    }

    #endregion

    #region inspector.documentar(.dll) y regresión

    [Fact]
    public void Documentar_Dll_LatDoc_MapeaFuncionesDesdeMetadatos()
    {
        string json = ((LatinoString)Documentar(RutaSampleV1, "latdoc")).Value;
        Assert.False(json.StartsWith('\uFEFF'));
        JsonNode root = JsonNode.Parse(json)!;
        Assert.Equal(1, root["esquema"]!.GetValue<int>());
        Assert.Equal("dll", root["tipo"]!.GetValue<string>());
        Assert.Equal("SamplePlugin", root["nombre"]!.GetValue<string>());
        Assert.Null(root["resumen"]);

        JsonArray simbolos = root["simbolos"]!.AsArray();
        Assert.Equal(6, simbolos.Count);
        Assert.DoesNotContain(simbolos, s => s!["nombre"]!.GetValue<string>().Contains("generico", StringComparison.Ordinal));

        JsonNode nulo = simbolos.Single(s => s!["nombre"]!.GetValue<string>() == "demo.nuloExplicito")!;
        Assert.Equal("metodo", nulo["clase"]!.GetValue<string>());
        Assert.Equal("demo", nulo["contenedor"]!.GetValue<string>());
        Assert.Equal("demo.nuloExplicito(x)", nulo["firma"]!.GetValue<string>());
        Assert.Equal("Acepta 'a | b' como alternativas.", nulo["descripcion"]!.GetValue<string>());
        JsonNode param = nulo["parametros"]!.AsArray().Single()!;
        Assert.Equal("x", param["nombre"]!.GetValue<string>());
        Assert.Null(param["porDefecto"]);
        Assert.Null(param["tipo"]);
        Assert.Null(param["descripcion"]);
        Assert.Equal("nulo", nulo["retorno"]!["tipo"]!.GetValue<string>());
        Assert.Null(nulo["retorno"]!["descripcion"]);
        Assert.Empty(nulo["ejemplos"]!.AsArray());
        Assert.Null(nulo["obsoleto"]);
        Assert.False(nulo["privado"]!.GetValue<bool>());
        Assert.Null(nulo["linea"]);

        JsonNode global = simbolos.Single(s => s!["nombre"]!.GetValue<string>() == "saludo")!;
        Assert.Equal("funcion", global["clase"]!.GetValue<string>());
        Assert.Null(global["contenedor"]);
        Assert.Equal("saludo(nombre)", global["firma"]!.GetValue<string>());
        Assert.Equal("cadena", global["retorno"]!["tipo"]!.GetValue<string>());

        JsonNode sinRetorno = simbolos.Single(s => s!["nombre"]!.GetValue<string>() == "demo.sinRetorno")!;
        Assert.Null(sinRetorno["retorno"]);
    }

    [Fact]
    public void Documentar_Dll_Json_EsIdenticoAlContratoV100()
    {
        string json = ((LatinoString)Documentar(RutaSampleV1, "json")).Value;
        using var doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;
        var propiedades = root.EnumerateObject().Select(p => p.Name).ToArray();
        Assert.Equal(new[]
        {
            "nombre", "ensamblado", "version", "versionCompleta", "versionEnsamblado", "versionArchivo",
            "commit", "framework", "coreRequerido", "ruta", "tamano", "sha256", "administrado", "esPlugin",
            "compilacion", "funciones"
        }, propiedades);
        Assert.Equal("SamplePlugin", root.GetProperty("nombre").GetString());
        Assert.Equal("1.0.0", root.GetProperty("version").GetString());
        Assert.True(root.GetProperty("esPlugin").GetBoolean());
        JsonElement funciones = root.GetProperty("funciones");
        Assert.Equal(6, funciones.GetArrayLength());
        Assert.All(funciones.EnumerateArray(), f =>
        {
            Assert.Equal(new[] { "nombre", "modulo", "argumentos", "ayuda", "retorno" },
                f.EnumerateObject().Select(p => p.Name).ToArray());
        });
        JsonElement sinRetorno = funciones.EnumerateArray().Single(f => f.GetProperty("nombre").GetString() == "demo.sinRetorno");
        Assert.Equal(JsonValueKind.Null, sinRetorno.GetProperty("retorno").ValueKind);
        JsonElement nuloExplicito = funciones.EnumerateArray().Single(f => f.GetProperty("nombre").GetString() == "demo.nuloExplicito");
        Assert.Equal("nulo", nuloExplicito.GetProperty("retorno").GetString());
    }

    [Fact]
    public void Documentar_Dll_Markdown_SinCambios()
    {
        string md = ((LatinoString)Documentar(RutaSampleV1, "markdown")).Value;
        Assert.StartsWith("# SamplePlugin v1.0.0", md, StringComparison.Ordinal);
        Assert.Contains("| Función | Módulo | Argumentos | Retorno | Ayuda |", md);
        Assert.Contains("| `demo.sinRetorno` | `demo` | — | no declarado | Función sin Returns declarado. |", md);
    }

    [Fact]
    public void Documentar_Formatos_ValidosEInvalidos()
    {
        Assert.Equal(
            ((LatinoString)Documentar(RutaSampleV1, "latdoc")).Value,
            ((LatinoString)Documentar(RutaSampleV1, "  LATDOC  ")).Value);

        var ex = Assert.Throws<RuntimeError>(() => Documentar(RutaSampleV1, "html"));
        Assert.Contains("Formato no soportado", ex.Message);
        Assert.Contains("latdoc", ex.Message);

        var exLat = Assert.Throws<RuntimeError>(() => Documentar(RutaCorpus("basico_funcion"), "yaml"));
        Assert.Contains("Formato no soportado", exLat.Message);
    }

    #endregion

    #region Resolución, robustez y rendimiento

    [Fact]
    public void Resolver_Lat_RutaSinExtension_YNombreSinExtension()
    {
        string lat = Path.Combine(_temp, "modulo_lat.lat");
        File.Copy(RutaCorpus("basico_funcion"), lat);
        string sinExtension = Path.Combine(_temp, "modulo_lat");

        Assert.Contains("\"nombre\": \"modulo_lat\"", ((LatinoString)Documentar(lat, "latdoc")).Value);
        var porRuta = Lista(Funciones(sinExtension));
        Assert.Equal(2, porRuta.Count);
        Assert.StartsWith("# modulo_lat", ((LatinoString)Documentar(sinExtension)).Value, StringComparison.Ordinal);

        // Extensión .LAT en mayúsculas: se detecta igualmente.
        string mayus = Path.Combine(_temp, "modulo_mayus.LAT");
        File.Copy(RutaCorpus("basico_funcion"), mayus);
        Assert.Equal(2, Lista(Funciones(mayus)).Count);
        Assert.Contains("\"tipo\": \"lat\"", ((LatinoString)Documentar(mayus, "latdoc")).Value);

        // Búsqueda por nombre sin ruta ni extensión: CWD -> BaseDirectory -> lib, .lat antes que .dll.
        string anterior = Directory.GetCurrentDirectory();
        try
        {
            Directory.SetCurrentDirectory(_temp);
            File.WriteAllText(Path.Combine(_temp, "zzmod.dll"), "no es un PE: debe perder ante zzmod.lat");
            File.Copy(RutaCorpus("local_y_repetidos"), Path.Combine(_temp, "zzmod.lat"));
            var porNombre = Lista(Funciones("zzmod"));
            Assert.Equal(new[] { "duplicada", "duplicada", "usarLocal" }, porNombre.Select(f => StrONulo(Get(f, "nombre"))).ToArray());
            Assert.Contains("\"nombre\": \"zzmod\"", ((LatinoString)Documentar("zzmod", "latdoc")).Value);
        }
        finally
        {
            Directory.SetCurrentDirectory(anterior);
        }
    }

    [Fact]
    public void Resolver_Lat_Inexistente_LanzaRuntimeError()
    {
        var ex1 = Assert.Throws<RuntimeError>(() => Documentar(Path.Combine(_temp, "no_existe.lat"), "latdoc"));
        Assert.Contains("No se encuentra el archivo", ex1.Message);

        var ex2 = Assert.Throws<RuntimeError>(() => Funciones("modulo_que_no_existe_xyz"));
        Assert.Contains("No se encuentra el módulo", ex2.Message);
    }

    [Fact]
    public void Analizar_PipeAisladoYComentariosRaros_NoExplota()
    {
        string ruta = CrearLat("pipe.lat",
            "## Función con pipe aislado que Lexer.ReadSymbol no tolera.\n" +
            "funcion conPipe(a, b)\n" +
            "    ret a | b\n" +
            "fin\n" +
            "\n" +
            "## Cadena con ### y ## dentro.\n" +
            "texto = \"## no es doc\n### tampoco\"\n" +
            "/* bloque con ## @param falso {x} y | aislado */\n" +
            "ultimo = 1\n");

        string json = ((LatinoString)Documentar(ruta, "latdoc")).Value;
        JsonNode root = JsonNode.Parse(json)!;
        JsonArray simbolos = root["simbolos"]!.AsArray();
        Assert.Equal(new[] { "conPipe", "texto", "ultimo" }, simbolos.Select(s => s!["nombre"]!.GetValue<string>()).ToArray());
        Assert.Equal("conPipe(a, b)", simbolos[0]!["firma"]!.GetValue<string>());
        Assert.Equal("Función con pipe aislado que Lexer.ReadSymbol no tolera.", simbolos[0]!["descripcion"]!.GetValue<string>());
        Assert.Equal("Cadena con ### y ## dentro.", simbolos[1]!["descripcion"]!.GetValue<string>());
        Assert.Null(simbolos[2]!["descripcion"]);

        Assert.Single(Lista(Funciones(ruta)));
    }

    [Fact]
    public void Analizar_ArchivoSintetico5000Lineas_EsRapido()
    {
        var sb = new System.Text.StringBuilder(5000 * 40);
        for (int i = 0; i < 1000; i++)
        {
            sb.Append("## Función sintética ").Append(i).Append(".\n");
            sb.Append("## @param a {numero} Primer argumento\n");
            sb.Append("funcion f").Append(i).Append("(a, b = \"x\")\n");
            sb.Append("    ret a\n");
            sb.Append("fin\n");
        }
        string ruta = CrearLat("grande.lat", sb.ToString());
        Assert.Equal(5000, sb.ToString().Split('\n').Length - 1);

        var reloj = Stopwatch.StartNew();
        string json = ((LatinoString)Documentar(ruta, "latdoc")).Value;
        reloj.Stop();

        JsonNode root = JsonNode.Parse(json)!;
        Assert.Equal(1000, root["simbolos"]!.AsArray().Count);
        Assert.Equal("f999(a, b = \"x\")", root["simbolos"]![999]!["firma"]!.GetValue<string>());
        Assert.True(reloj.ElapsedMilliseconds < 1500, $"El análisis de 5000 líneas tardó {reloj.ElapsedMilliseconds} ms.");
    }

    #endregion
}
