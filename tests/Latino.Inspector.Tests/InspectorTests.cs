using System.Buffers.Binary;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Latino.Core.Runtime;
using Latino.Core.Types;
using Xunit;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace Latino.Inspector.Tests;

public sealed class InspectorTests : IDisposable
{
    private static readonly string RepoRoot = BuscarRaiz();
    private static readonly string Configuracion =
#if DEBUG
        "Debug";
#else
        "Release";
#endif

    private readonly string _temp;

    public InspectorTests()
    {
        _temp = Path.Combine(Path.GetTempPath(), "inspector_tests_" + Guid.NewGuid().ToString("N"));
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

    private static string Fixture(string carpeta, string archivo) =>
        Path.Combine(RepoRoot, "tests", "fixtures", carpeta, "bin", Configuracion, "net10.0", archivo);

    private static string RutaTrap => Fixture("TrapPlugin", "TrapPlugin.dll");
    private static string RutaSampleV1 => Fixture("SamplePlugin", "SamplePlugin.dll");
    private static string RutaSampleV2 => Fixture("SamplePluginV2", "SamplePlugin.dll");
    private static string RutaSampleV3 => Fixture("SamplePluginV3", "SamplePlugin.dll");
    private static string RutaTercero => Fixture("TerceroLib", "FixtureTercero.dll");
    private static string RutaFuture => Fixture("FuturePlugin", "FuturePlugin.dll");

    private static LatinoString S(string v) => new(v);
    private static LatinoNumber N(double v) => new(v);
    private static LatinoBoolean B(bool v) => new(v);
    private static LatinoList L(params LatinoObject[] items) => new(items.ToList());

    private static LatinoObject Get(LatinoObject o, string clave) =>
        ((LatinoDictionary)o).Pairs[new LatinoString(clave)];

    private static bool Tiene(LatinoObject o, string clave) =>
        ((LatinoDictionary)o).Pairs.ContainsKey(new LatinoString(clave));

    private static string Str(LatinoObject o) => ((LatinoString)o).Value;
    private static bool Bool(LatinoObject o) => ((LatinoBoolean)o).Value;
    private static double Num(LatinoObject o) => ((LatinoNumber)o).Value;
    private static List<LatinoObject> Lista(LatinoObject o) => ((LatinoList)o).Elements;
    private static bool EsNulo(LatinoObject? o) => o is null || o is LatinoNull;

    private static string? StrONulo(LatinoObject o) => EsNulo(o) ? null : Str(o);

    private static LatinoObject Examinar(string ruta) => InspectorPlugin.Examinar([S(ruta)]);
    private static LatinoObject Version(string ruta) => InspectorPlugin.Version([S(ruta)]);
    private static LatinoObject Funciones(string ruta) => InspectorPlugin.Funciones([S(ruta)]);
    private static LatinoObject Referencias(string ruta) => InspectorPlugin.Referencias([S(ruta)]);
    private static LatinoObject EsPlugin(string ruta) => InspectorPlugin.EsPlugin([S(ruta)]);
    private static LatinoObject Huella(string ruta) => InspectorPlugin.Huella([S(ruta)]);
    private static LatinoObject Compatible(string ruta) => InspectorPlugin.Compatible([S(ruta)]);
    private static LatinoObject Capacidades(string ruta) => InspectorPlugin.Capacidades([S(ruta)]);
    private static LatinoObject Comparar(string a, string b) => InspectorPlugin.Comparar([S(a), S(b)]);
    private static LatinoObject Documentar(string ruta, string? formato = null) =>
        formato is null ? InspectorPlugin.Documentar([S(ruta)]) : InspectorPlugin.Documentar([S(ruta), S(formato)]);

    private static string Sha256Archivo(string ruta) =>
        Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(ruta)));

    /// <summary>Ruta real de kernel32.dll (solo se usa en el test exclusivo de Windows).</summary>
    private static string RutaKernel32Windows()
    {
        string ruta = Path.Combine(Environment.SystemDirectory, "kernel32.dll");
        if (!File.Exists(ruta))
            throw new InvalidOperationException("No se encontró kernel32.dll en SystemDirectory.");
        return ruta;
    }

    /// <summary>
    /// Crea en _temp un binario PE32 válido mínimo SIN metadatos CLI: DOS header (MZ + e_lfanew),
    /// firma PE\0\0, COFF header, Optional Header PE32 con NumberOfRvaAndSizes = 16 y la entrada
    /// #14 (CLR Runtime Header) en 0,0, más una sección .text. PEReader.HasMetadata == false
    /// de forma idéntica en Windows, Linux y macOS.
    /// </summary>
    private string CrearPeNativoMinimo(string nombre = "nativa.dll")
    {
        const int e_lfanew = 0x80;
        const int tamCabecera = 0x200;
        const int tamSeccion = 0x200;
        byte[] imagen = new byte[tamCabecera + tamSeccion];

        // DOS header: "MZ" y puntero a la firma PE en 0x3C
        imagen[0] = (byte)'M';
        imagen[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(imagen.AsSpan(0x3C), e_lfanew);

        // Firma PE
        "PE\0\0"u8.CopyTo(imagen.AsSpan(e_lfanew));

        // COFF File Header (20 bytes)
        int coff = e_lfanew + 4;
        BinaryPrimitives.WriteUInt16LittleEndian(imagen.AsSpan(coff + 0), 0x014C);  // IMAGE_FILE_MACHINE_I386
        BinaryPrimitives.WriteUInt16LittleEndian(imagen.AsSpan(coff + 2), 1);       // NumberOfSections
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(coff + 4), 0);       // TimeDateStamp
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(coff + 8), 0);       // PointerToSymbolTable
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(coff + 12), 0);      // NumberOfSymbols
        BinaryPrimitives.WriteUInt16LittleEndian(imagen.AsSpan(coff + 16), 0x00E0); // SizeOfOptionalHeader (PE32)
        BinaryPrimitives.WriteUInt16LittleEndian(imagen.AsSpan(coff + 18), 0x2102); // EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL

        // Optional Header PE32 (224 bytes)
        int opt = coff + 20;
        BinaryPrimitives.WriteUInt16LittleEndian(imagen.AsSpan(opt + 0), 0x010B);   // Magic PE32
        imagen[opt + 2] = 1;                                                        // MajorLinkerVersion
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 4), 0x200);    // SizeOfCode
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 16), 0x1000);  // AddressOfEntryPoint
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 20), 0x1000);  // BaseOfCode
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 24), 0x2000);  // BaseOfData
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 28), 0x10000000); // ImageBase
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 32), 0x1000);  // SectionAlignment
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 36), 0x200);   // FileAlignment
        BinaryPrimitives.WriteUInt16LittleEndian(imagen.AsSpan(opt + 40), 4);       // MajorOperatingSystemVersion
        BinaryPrimitives.WriteUInt16LittleEndian(imagen.AsSpan(opt + 48), 4);       // MajorSubsystemVersion
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 56), 0x2000);  // SizeOfImage
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 60), 0x200);   // SizeOfHeaders
        BinaryPrimitives.WriteUInt16LittleEndian(imagen.AsSpan(opt + 68), 3);       // Subsystem (CUI)
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 72), 0x100000); // SizeOfStackReserve
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 76), 0x1000);  // SizeOfStackCommit
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 80), 0x100000); // SizeOfHeapReserve
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 84), 0x1000);  // SizeOfHeapCommit
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(opt + 92), 16);      // NumberOfRvaAndSizes = 16
        // DataDirectory[0..15] en opt+96..opt+224: todos ceros; la entrada #14 (CLR Runtime Header) queda en 0,0.

        // Section Header ".text" (40 bytes)
        int sec = opt + 0xE0;
        ".text"u8.CopyTo(imagen.AsSpan(sec));                                       // Name (8 bytes, relleno con ceros)
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(sec + 8), 0x10);     // VirtualSize
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(sec + 12), 0x1000);  // VirtualAddress
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(sec + 16), 0x200);   // SizeOfRawData
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(sec + 20), 0x200);   // PointerToRawData
        BinaryPrimitives.WriteUInt32LittleEndian(imagen.AsSpan(sec + 36), 0x60000020); // CODE | EXECUTE | READ

        string ruta = Path.Combine(_temp, nombre);
        File.WriteAllBytes(ruta, imagen);
        return ruta;
    }

    private static string[] NombresFuncionesInspector() =>
    [
        "examinar", "version", "funciones", "referencias", "esPlugin", "huella", "buscar",
        "cargados", "localizar", "latino", "compatible", "capacidades", "comparar", "documentar"
    ];

    private string CrearArchivoTexto(string nombre, string contenido)
    {
        string ruta = Path.Combine(_temp, nombre);
        File.WriteAllText(ruta, contenido);
        return ruta;
    }

    private static List<string> NombresDeLista(LatinoObject lista, string clave = "nombre") =>
        Lista(lista).Select(e => Str(Get(e, clave))).ToList();

    #endregion

    #region Recurso BCL incrustado y contrato del ensamblado

    [Fact]
    public void RecursoBcl_EstaIncrustadoConAlMenos100Ensamblados()
    {
        using Stream? stream = typeof(InspectorPlugin).Assembly
            .GetManifestResourceStream("Latino.Inspector.bcl_assemblies.txt");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var lineas = new List<string>();
        string? linea;
        while ((linea = reader.ReadLine()) is not null)
        {
            if (linea.Trim().Length > 0) lineas.Add(linea.Trim());
        }
        Assert.True(lineas.Count >= 100, $"Se esperaban >= 100 ensamblados BCL y hay {lineas.Count}.");
        Assert.Contains("System.Runtime", lineas);
        Assert.Contains("System.Net.Http", lineas);
        Assert.Contains("System.IO.FileSystem", lineas);
        Assert.DoesNotContain("Latino.Core", lineas);
    }

    [Fact]
    public void RecursoBcl_EstaOrdenadoOrdinalmenteYSinDuplicados()
    {
        using Stream? stream = typeof(InspectorPlugin).Assembly
            .GetManifestResourceStream("Latino.Inspector.bcl_assemblies.txt");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var lineas = new List<string>();
        string? linea;
        while ((linea = reader.ReadLine()) is not null)
        {
            if (linea.Trim().Length > 0) lineas.Add(linea.Trim());
        }
        var ordenadas = lineas.OrderBy(l => l, StringComparer.Ordinal).ToList();
        Assert.Equal(ordenadas, lineas);
        Assert.Equal(lineas.Distinct(StringComparer.Ordinal).Count(), lineas.Count);
    }

    [Fact]
    public void Ensamblado_ExponeExactamente14FuncionesInspector()
    {
        var atributos = typeof(InspectorPlugin).Assembly.GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly))
            .Select(m => (Metodo: m, Atributo: m.GetCustomAttribute<LatinoExtensionAttribute>()))
            .Where(x => x.Atributo is not null)
            .ToList();

        Assert.Equal(14, atributos.Count);
        var nombres = atributos.Select(x => x.Atributo!.FunctionName)
            .OrderBy(n => n, StringComparer.Ordinal).ToList();
        var esperados = NombresFuncionesInspector()
            .Select(n => "inspector." + n)
            .OrderBy(n => n, StringComparer.Ordinal).ToList();
        Assert.Equal(esperados, nombres);
    }

    [Fact]
    public void Ensamblado_TodasLasFuncionesSonCamelCaseConMetadatosCompletos()
    {
        var atributos = typeof(InspectorPlugin).Assembly.GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly))
            .Select(m => (Metodo: m, Atributo: m.GetCustomAttribute<LatinoExtensionAttribute>()))
            .Where(x => x.Atributo is not null)
            .ToList();

        foreach (var (metodo, atributo) in atributos)
        {
            string nombre = atributo!.FunctionName;
            Assert.StartsWith("inspector.", nombre, StringComparison.Ordinal);
            string corto = nombre["inspector.".Length..];
            Assert.Matches("^[a-z][a-zA-Z0-9]*$", corto);
            Assert.False(string.IsNullOrWhiteSpace(atributo.Help));
            Assert.False(string.IsNullOrWhiteSpace(atributo.Returns));
            Assert.NotNull(atributo.Args);

            var parametros = metodo.GetParameters();
            bool firmaSimple = parametros.Length == 1 && parametros[0].ParameterType == typeof(List<LatinoObject>);
            bool firmaCompleta = parametros.Length == 2 &&
                                 parametros[0].ParameterType == typeof(Interpreter) &&
                                 parametros[1].ParameterType == typeof(List<LatinoObject>);
            Assert.True(firmaSimple || firmaCompleta, $"Firma inválida en {nombre}");
        }
    }

    [Fact]
    public void SalidaDelPlugin_SoloContieneInspectorDllYPdbSinLatinoCore()
    {
        string outDir = Path.Combine(RepoRoot, "src", "Latino.Inspector", "bin", Configuracion, "net10.0");
        Assert.True(Directory.Exists(outDir), $"No existe el directorio de salida: {outDir}");
        var archivos = Directory.GetFiles(outDir).Select(Path.GetFileName).OrderBy(f => f, StringComparer.Ordinal).ToList();
        Assert.Contains("inspector.dll", archivos);
        Assert.Contains("inspector.pdb", archivos);
        Assert.DoesNotContain("Latino.Core.dll", archivos);
        Assert.DoesNotContain(archivos, f => f!.EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase));
        Assert.All(archivos, f => Assert.True(f is "inspector.dll" or "inspector.pdb", $"Archivo inesperado en la salida: {f}"));
    }

    #endregion

    #region Plugin trampa con [ModuleInitializer]

    [Fact]
    public void TrapPlugin_NuncaSeEjecutaElModuleInitializer()
    {
        string marcador = Path.Combine(Path.GetTempPath(), "latino_inspector_trap_marker.txt");
        if (File.Exists(marcador)) File.Delete(marcador);
        string ruta = RutaTrap;
        Assert.True(File.Exists(ruta), $"No existe el fixture: {ruta}");

        var examinar = Examinar(ruta);
        Version(ruta);
        Funciones(ruta);
        Referencias(ruta);
        EsPlugin(ruta);
        Huella(ruta);
        Compatible(ruta);
        Capacidades(ruta);
        Comparar(ruta, ruta);
        Documentar(ruta);
        Documentar(ruta, "json");

        Assert.False(File.Exists(marcador),
            "El [ModuleInitializer] del plugin trampa se ejecutó: inspector cargó el ensamblado en el proceso.");
        Assert.True(Bool(Get(examinar, "esPlugin")));
        Assert.Equal(1, Num(Get(examinar, "funciones")));
    }

    [Fact]
    public void TrapPlugin_NoApareceCargadoEnElAppDomain()
    {
        Assert.DoesNotContain(AppDomain.CurrentDomain.GetAssemblies(),
            a => string.Equals(a.GetName().Name, "TrapPlugin", StringComparison.OrdinalIgnoreCase));
        Examinar(RutaTrap);
        Funciones(RutaTrap);
        Documentar(RutaTrap, "json");
        Assert.DoesNotContain(AppDomain.CurrentDomain.GetAssemblies(),
            a => string.Equals(a.GetName().Name, "TrapPlugin", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void TrapPlugin_FuncionTrampaPingSeListaCorrectamente()
    {
        var funciones = Funciones(RutaTrap);
        var lista = Lista(funciones);
        Assert.Single(lista);
        Assert.Equal("trampa.ping", Str(Get(lista[0], "nombre")));
        Assert.Equal("trampa", Str(Get(lista[0], "modulo")));
        Assert.Equal("logico", Str(Get(lista[0], "retorno")));
        Assert.Equal("Función de prueba del plugin trampa.", Str(Get(lista[0], "ayuda")));
    }

    #endregion

    #region examinar y version

    [Fact]
    public void Examinar_SamplePlugin_DevuelveTodasLasClavesEsperadas()
    {
        var ficha = Examinar(RutaSampleV1);
        string[] claves =
        [
            "nombre", "ensamblado", "version", "versionCompleta", "versionEnsamblado", "versionArchivo",
            "commit", "framework", "coreRequerido", "ruta", "tamano", "sha256", "administrado",
            "esPlugin", "compilacion", "funciones"
        ];
        Assert.Equal(16, ((LatinoDictionary)ficha).Pairs.Count);
        foreach (string clave in claves) Assert.True(Tiene(ficha, clave), $"Falta la clave '{clave}'.");
    }

    [Fact]
    public void Examinar_SamplePlugin_ValoresDeIdentidadYVersion()
    {
        var ficha = Examinar(RutaSampleV1);
        Assert.Equal("SamplePlugin", Str(Get(ficha, "nombre")));
        Assert.Equal("SamplePlugin", Str(Get(ficha, "ensamblado")));
        Assert.Equal("1.0.0", Str(Get(ficha, "version")));
        Assert.Equal("1.0.0.0", Str(Get(ficha, "versionEnsamblado")));
        Assert.Equal("1.0.0.0", Str(Get(ficha, "versionArchivo")));
        Assert.Equal(".NETCoreApp,Version=v10.0", Str(Get(ficha, "framework")));
        Assert.Equal("1.0.81", Str(Get(ficha, "coreRequerido")));
        string completa = Str(Get(ficha, "versionCompleta"));
        Assert.StartsWith("1.0.0", completa, StringComparison.Ordinal);
        int mas = completa.IndexOf('+');
        if (mas >= 0)
            Assert.Equal(completa[(mas + 1)..], Str(Get(ficha, "commit")));
        else
            Assert.True(EsNulo(Get(ficha, "commit")));
    }

    [Fact]
    public void Examinar_SamplePlugin_ValoresDeArchivoYCompilacion()
    {
        var ficha = Examinar(RutaSampleV1);
        Assert.Equal(Path.GetFullPath(RutaSampleV1), Str(Get(ficha, "ruta")));
        Assert.Equal(new FileInfo(RutaSampleV1).Length, Num(Get(ficha, "tamano")));
        Assert.Equal(Sha256Archivo(RutaSampleV1), Str(Get(ficha, "sha256")));
        Assert.True(Bool(Get(ficha, "administrado")));
        Assert.True(Bool(Get(ficha, "esPlugin")));
        Assert.Equal(6, Num(Get(ficha, "funciones")));
        Assert.Equal(Configuracion, Str(Get(ficha, "compilacion")));
    }

    [Fact]
    public void Version_DevuelveSemverSinCommit()
    {
        Assert.Equal("1.0.0", Str(Version(RutaSampleV1)));
        Assert.Equal("1.1.0", Str(Version(RutaSampleV2)));
        Assert.Equal("1.2.0", Str(Version(RutaSampleV3)));
        Assert.Equal("1.0.0", Str(Version(RutaTercero)));
    }

    [Fact]
    public void Version_BibliotecaNativaDevuelveNulo()
    {
        Assert.True(EsNulo(Version(CrearPeNativoMinimo())));
    }

    [Fact]
    public void Version_InformacionalConCommitSeSeparaCorrectamente()
    {
        var ficha = Examinar(RutaSampleV1);
        string completa = Str(Get(ficha, "versionCompleta"));
        string version = Str(Get(ficha, "version"));
        Assert.Equal("1.0.0", version);
        Assert.DoesNotContain("+", version);
        if (completa.Contains('+'))
            Assert.DoesNotContain("+", Str(Get(ficha, "commit")));
    }

    #endregion

    #region funciones

    [Fact]
    public void Funciones_SamplePlugin_IncluyeGlobalesInternasYDeModulo()
    {
        var nombres = NombresDeLista(Funciones(RutaSampleV1));
        Assert.Equal(
            new[] { "demo.nuloExplicito", "demo.oculta", "demo.simular", "demo.sinRetorno", "demo.sumar", "saludo" },
            nombres);
    }

    [Fact]
    public void Funciones_SamplePlugin_IgnoraGenericoAbiertoPrivadaYFirmaInvalida()
    {
        var nombres = NombresDeLista(Funciones(RutaSampleV1));
        Assert.DoesNotContain("demo.generico", nombres);
        Assert.DoesNotContain("demo.privada", nombres);
        Assert.DoesNotContain("demo.malaFirma", nombres);
    }

    [Fact]
    public void Funciones_ReturnsOmitidoEsNuloYReturnsNuloExplicitoSeConserva()
    {
        var lista = Lista(Funciones(RutaSampleV1));
        var sinRetorno = lista.Single(f => Str(Get(f, "nombre")) == "demo.sinRetorno");
        var nuloExplicito = lista.Single(f => Str(Get(f, "nombre")) == "demo.nuloExplicito");

        Assert.True(EsNulo(Get(sinRetorno, "retorno")), "Returns omitido debe ser nulo.");
        Assert.Equal("nulo", Str(Get(nuloExplicito, "retorno")));
        Assert.Equal("x", Str(Get(nuloExplicito, "argumentos")));
    }

    [Fact]
    public void Funciones_ClaseInternaYArgumentosAyudaSeDecodifican()
    {
        var lista = Lista(Funciones(RutaSampleV1));
        var oculta = lista.Single(f => Str(Get(f, "nombre")) == "demo.oculta");
        Assert.Equal("demo", Str(Get(oculta, "modulo")));
        Assert.Equal("logico", Str(Get(oculta, "retorno")));
        Assert.True(EsNulo(Get(oculta, "argumentos")));
        Assert.Equal("Función pública dentro de una clase interna.", Str(Get(oculta, "ayuda")));

        var saludo = lista.Single(f => Str(Get(f, "nombre")) == "saludo");
        Assert.True(EsNulo(Get(saludo, "modulo")));
        Assert.Equal("nombre", Str(Get(saludo, "argumentos")));
        Assert.Equal("cadena", Str(Get(saludo, "retorno")));
        Assert.Equal("Saluda a la persona indicada.", Str(Get(saludo, "ayuda")));
    }

    [Fact]
    public void Funciones_SeDevuelvenOrdenadasOrdinalmentePorNombre()
    {
        var nombres = NombresDeLista(Funciones(RutaSampleV2));
        Assert.Equal(nombres.OrderBy(n => n, StringComparer.Ordinal).ToList(), nombres);
        Assert.Contains("demo.nueva", nombres);
        Assert.DoesNotContain("demo.oculta", nombres);
    }

    [Fact]
    public void Funciones_BibliotecaNativaDevuelveListaVacia()
    {
        Assert.Empty(Lista(Funciones(CrearPeNativoMinimo())));
    }

    #endregion

    #region referencias

    [Fact]
    public void Referencias_SamplePlugin_ClasificaBclLatinoYTercero()
    {
        var lista = Lista(Referencias(RutaSampleV1));
        Assert.NotEmpty(lista);

        var porNombre = lista.ToDictionary(r => Str(Get(r, "nombre")), r => r, StringComparer.Ordinal);
        Assert.Equal("latino", Str(Get(porNombre["Latino.Core"], "tipo")));
        Assert.Equal("1.0.81.0", Str(Get(porNombre["Latino.Core"], "version")));
        Assert.Equal("tercero", Str(Get(porNombre["FixtureTercero"], "tipo")));
        Assert.Equal("1.0.0.0", Str(Get(porNombre["FixtureTercero"], "version")));
        Assert.Contains(porNombre.Values, r => Str(Get(r, "tipo")) == "bcl");

        Assert.All(lista, r =>
        {
            string nombre = Str(Get(r, "nombre"));
            string tipo = Str(Get(r, "tipo"));
            Assert.Contains(tipo, new[] { "bcl", "latino", "tercero" });
            if (nombre.StartsWith("System.", StringComparison.Ordinal))
                Assert.NotEqual("tercero", tipo);
        });
    }

    [Fact]
    public void Referencias_SeDevuelvenOrdenadasOrdinalmentePorNombre()
    {
        var nombres = NombresDeLista(Referencias(RutaSampleV1));
        Assert.Equal(nombres.OrderBy(n => n, StringComparer.Ordinal).ToList(), nombres);
    }

    [Fact]
    public void Referencias_TerceroLib_SoloTieneBcl()
    {
        var lista = Lista(Referencias(RutaTercero));
        Assert.NotEmpty(lista);
        Assert.All(lista, r => Assert.Equal("bcl", Str(Get(r, "tipo"))));
    }

    [Fact]
    public void Referencias_BibliotecaNativaDevuelveListaVacia()
    {
        Assert.Empty(Lista(Referencias(CrearPeNativoMinimo())));
    }

    #endregion

    #region esPlugin, huella y capacidades

    [Fact]
    public void EsPlugin_VerdaderoParaPluginsYFalsoParaOtros()
    {
        Assert.True(Bool(EsPlugin(RutaSampleV1)));
        Assert.True(Bool(EsPlugin(RutaSampleV2)));
        Assert.True(Bool(EsPlugin(RutaTrap)));
        Assert.True(Bool(EsPlugin(RutaFuture)));
        Assert.False(Bool(EsPlugin(RutaTercero)));
        Assert.False(Bool(EsPlugin(CrearPeNativoMinimo())));
    }

    [Fact]
    public void Huella_CoincideConSha256YEsHexMinusculoDe64Caracteres()
    {
        string huella = Str(Huella(RutaSampleV1));
        Assert.Equal(Sha256Archivo(RutaSampleV1), huella);
        Assert.Matches("^[0-9a-f]{64}$", huella);
    }

    [Fact]
    public void Huella_FuncionaConCualquierArchivoNoPe()
    {
        string ruta = CrearArchivoTexto("nota.txt", "contenido de prueba");
        string esperado = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(ruta)));
        Assert.Equal(esperado, Str(Huella(ruta)));
    }

    [Fact]
    public void Capacidades_SamplePlugin_DetectaLasSeisCategorias()
    {
        var cap = Capacidades(RutaSampleV1);
        string[] categorias = ["red", "procesos", "archivos", "entorno", "cargaDinamica", "nativo"];
        foreach (string categoria in categorias)
        {
            Assert.True(Tiene(cap, categoria), $"Falta la categoría '{categoria}'.");
            var bloque = Get(cap, categoria);
            Assert.True(Bool(Get(bloque, "detectado")), $"La categoría '{categoria}' no fue detectada.");
            Assert.NotEmpty(Lista(Get(bloque, "indicios")));
        }
        Assert.True(Bool(Get(cap, "esHeuristica")));
        Assert.Contains("sandbox", Str(Get(cap, "nota")));
    }

    [Fact]
    public void Capacidades_SamplePlugin_IndiciosEsperadosPorCategoria()
    {
        var cap = Capacidades(RutaSampleV1);

        List<string> Indicios(string categoria) =>
            Lista(Get(Get(cap, categoria), "indicios")).Select(Str).ToList();

        Assert.Contains("System.Net.Http.HttpClient", Indicios("red"));
        Assert.Contains("System.Diagnostics.Process", Indicios("procesos"));
        Assert.Contains("System.Diagnostics.ProcessStartInfo", Indicios("procesos"));
        Assert.Contains("System.IO.File", Indicios("archivos"));
        Assert.Contains("System.Environment", Indicios("entorno"));
        Assert.Contains("System.Activator.CreateInstance", Indicios("cargaDinamica"));
        Assert.Contains("System.Reflection.Assembly.Load", Indicios("cargaDinamica"));
        Assert.Contains("System.Type.GetType", Indicios("cargaDinamica"));
        Assert.Contains(Indicios("nativo"), i => i.Contains("kernel32.dll!", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Capacidades_IndiciosOrdenadosYDetectadoCoherente()
    {
        var cap = Capacidades(RutaSampleV1);
        foreach (string categoria in new[] { "red", "procesos", "archivos", "entorno", "cargaDinamica", "nativo" })
        {
            var indicios = Lista(Get(Get(cap, categoria), "indicios")).Select(Str).ToList();
            Assert.Equal(indicios.OrderBy(i => i, StringComparer.Ordinal).ToList(), indicios);
            Assert.Equal(indicios.Count > 0, Bool(Get(Get(cap, categoria), "detectado")));
        }
    }

    [Fact]
    public void Capacidades_TerceroLib_SinIndicios()
    {
        var cap = Capacidades(RutaTercero);
        foreach (string categoria in new[] { "red", "procesos", "archivos", "entorno", "cargaDinamica", "nativo" })
        {
            var bloque = Get(cap, categoria);
            Assert.False(Bool(Get(bloque, "detectado")), $"'{categoria}' no debería detectarse en FixtureTercero.");
            Assert.Empty(Lista(Get(bloque, "indicios")));
        }
        Assert.True(Bool(Get(cap, "esHeuristica")));
    }

    [Fact]
    public void Capacidades_BibliotecaNativa_NoLanzaErrorYSinDetecciones()
    {
        var cap = Capacidades(CrearPeNativoMinimo());
        Assert.True(Bool(Get(cap, "esHeuristica")));
        Assert.False(Bool(Get(Get(cap, "nativo"), "detectado")));
    }

    #endregion

    #region comparar

    [Fact]
    public void Comparar_V1AV2_DetectaAgregadaEliminadaYModificadas()
    {
        var diff = Comparar(RutaSampleV1, RutaSampleV2);
        Assert.Equal("1.0.0", Str(Get(diff, "versionAnterior")));
        Assert.Equal("1.1.0", Str(Get(diff, "versionNueva")));
        Assert.Equal(new[] { "demo.nueva" }, NombresDeLista(Get(diff, "agregadas")));
        Assert.Equal(new[] { "demo.oculta" }, NombresDeLista(Get(diff, "eliminadas")));
        Assert.True(Bool(Get(diff, "rompe")));
    }

    [Fact]
    public void Comparar_V1AV2_ModificadasConCamposAntesYDespues()
    {
        var diff = Comparar(RutaSampleV1, RutaSampleV2);
        var modificadas = Lista(Get(diff, "modificadas"));
        Assert.Equal(2, modificadas.Count);

        var sinRetorno = modificadas[0];
        Assert.Equal("demo.sinRetorno", Str(Get(sinRetorno, "nombre")));
        Assert.Equal(new[] { "ayuda" }, Lista(Get(sinRetorno, "camposModificados")).Select(Str).ToArray());
        Assert.True(EsNulo(Get(Get(sinRetorno, "antes"), "retorno")));
        Assert.True(EsNulo(Get(Get(sinRetorno, "despues"), "retorno")));
        Assert.Equal("Función sin Returns declarado.", Str(Get(Get(sinRetorno, "antes"), "ayuda")));
        Assert.Equal("Función sin Returns declarado (ayuda actualizada).", Str(Get(Get(sinRetorno, "despues"), "ayuda")));

        var sumar = modificadas[1];
        Assert.Equal("demo.sumar", Str(Get(sumar, "nombre")));
        Assert.Equal(new[] { "argumentos" }, Lista(Get(sumar, "camposModificados")).Select(Str).ToArray());
        Assert.Equal("a, b", Str(Get(Get(sumar, "antes"), "argumentos")));
        Assert.Equal("a, b, c", Str(Get(Get(sumar, "despues"), "argumentos")));
    }

    [Fact]
    public void Comparar_V2AV3_SoloAgregaYCambiaAyuda_NoRompe()
    {
        var diff = Comparar(RutaSampleV2, RutaSampleV3);
        Assert.Equal(new[] { "demo.otra" }, NombresDeLista(Get(diff, "agregadas")));
        Assert.Empty(Lista(Get(diff, "eliminadas")));
        var modificadas = Lista(Get(diff, "modificadas"));
        Assert.Single(modificadas);
        Assert.Equal("demo.nuloExplicito", Str(Get(modificadas[0], "nombre")));
        Assert.Equal(new[] { "ayuda" }, Lista(Get(modificadas[0], "camposModificados")).Select(Str).ToArray());
        Assert.False(Bool(Get(diff, "rompe")));
    }

    [Fact]
    public void Comparar_MismoArchivo_NoTieneDiferencias()
    {
        var diff = Comparar(RutaSampleV1, RutaSampleV1);
        Assert.Empty(Lista(Get(diff, "agregadas")));
        Assert.Empty(Lista(Get(diff, "eliminadas")));
        Assert.Empty(Lista(Get(diff, "modificadas")));
        Assert.False(Bool(Get(diff, "rompe")));
    }

    #endregion

    #region documentar

    [Fact]
    public void Documentar_Markdown_TieneTablaYEscapeDePipeYNoDeclarado()
    {
        string md = Str(Documentar(RutaSampleV1));
        Assert.StartsWith("# SamplePlugin v1.0.0", md, StringComparison.Ordinal);
        Assert.Contains("| Función | Módulo | Argumentos | Retorno | Ayuda |", md);
        Assert.Contains("| `demo.sinRetorno` | `demo` | — | no declarado | Función sin Returns declarado. |", md);
        Assert.Contains(@"Acepta 'a \| b' como alternativas.", md);
        Assert.Contains("| `demo.nuloExplicito` | `demo` | `x` | `nulo` |", md);
        Assert.Contains("| `saludo` | — | `nombre` | `cadena` |", md);
        Assert.DoesNotContain("demo.generico", md);
    }

    [Fact]
    public void Documentar_PorDefectoEsMarkdown()
    {
        string porDefecto = Str(Documentar(RutaSampleV1));
        string explicito = Str(Documentar(RutaSampleV1, "markdown"));
        Assert.Equal(explicito, porDefecto);
    }

    [Fact]
    public void Documentar_JsonEsParseableYSinBom()
    {
        string json = Str(Documentar(RutaSampleV1, "json"));
        Assert.False(json.StartsWith('\uFEFF'));
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.Equal("SamplePlugin", root.GetProperty("nombre").GetString());
        Assert.Equal("1.0.0", root.GetProperty("version").GetString());
        Assert.True(root.GetProperty("esPlugin").GetBoolean());
        var funciones = root.GetProperty("funciones");
        Assert.Equal(6, funciones.GetArrayLength());

        var sinRetorno = funciones.EnumerateArray().Single(f => f.GetProperty("nombre").GetString() == "demo.sinRetorno");
        Assert.Equal(JsonValueKind.Null, sinRetorno.GetProperty("retorno").ValueKind);

        var nuloExplicito = funciones.EnumerateArray().Single(f => f.GetProperty("nombre").GetString() == "demo.nuloExplicito");
        Assert.Equal("nulo", nuloExplicito.GetProperty("retorno").GetString());
    }

    [Fact]
    public void Documentar_RechazaFormatoInvalido()
    {
        var ex = Assert.Throws<RuntimeError>(() => Documentar(RutaSampleV1, "html"));
        Assert.Contains("Formato no soportado", ex.Message);
    }

    [Fact]
    public void Documentar_BibliotecaNativaYEnsambladoSinFunciones()
    {
        string mdNativo = Str(Documentar(CrearPeNativoMinimo()));
        Assert.Contains("no es un ensamblado administrado", mdNativo);
        string jsonNativo = Str(Documentar(CrearPeNativoMinimo(), "json"));
        using (var doc = JsonDocument.Parse(jsonNativo))
            Assert.False(doc.RootElement.GetProperty("administrado").GetBoolean());

        string mdTercero = Str(Documentar(RutaTercero));
        Assert.Contains("no exporta funciones de plugin", mdTercero);
    }

    #endregion

    #region Biblioteca nativa y archivos no-PE

    [Fact]
    public void Examinar_PeNativo_NoEsAdministrado()
    {
        string ruta = CrearPeNativoMinimo();
        var ficha = Examinar(ruta);
        Assert.False(Bool(Get(ficha, "administrado")));
        Assert.False(Bool(Get(ficha, "esPlugin")));
        Assert.Equal(0, Num(Get(ficha, "funciones")));
        Assert.True(EsNulo(Get(ficha, "ensamblado")));
        Assert.True(EsNulo(Get(ficha, "version")));
        Assert.True(EsNulo(Get(ficha, "framework")));
        Assert.True(EsNulo(Get(ficha, "coreRequerido")));
        Assert.True(EsNulo(Get(ficha, "compilacion")));
        Assert.Equal(Sha256Archivo(ruta), Str(Get(ficha, "sha256")));
        Assert.Equal(Path.GetFileNameWithoutExtension(ruta), Str(Get(ficha, "nombre")));
    }

    [Fact]
    public void Examinar_Kernel32Real_SoloWindows()
    {
        if (!OperatingSystem.IsWindows()) return;
        string ruta = RutaKernel32Windows();
        var ficha = Examinar(ruta);
        Assert.False(Bool(Get(ficha, "administrado")));
        Assert.False(Bool(Get(ficha, "esPlugin")));
        Assert.Equal(0, Num(Get(ficha, "funciones")));
        Assert.Equal(Sha256Archivo(ruta), Str(Get(ficha, "sha256")));
    }

    [Fact]
    public void Examinar_TextoRenombradoADll_LanzaRuntimeError()
    {
        string ruta = CrearArchivoTexto("falso.dll", "esto no es un binario PE");
        var ex = Assert.Throws<RuntimeError>(() => Examinar(ruta));
        Assert.Contains("no es un binario PE válido", ex.Message);
    }

    [Fact]
    public void Examinar_ArchivoInexistente_LanzaRuntimeError()
    {
        var ex = Assert.Throws<RuntimeError>(() => Examinar(Path.Combine(_temp, "no_existe.dll")));
        Assert.Contains("No se encuentra el archivo", ex.Message);
    }

    [Fact]
    public void EsPlugin_TextoRenombradoADll_LanzaRuntimeError()
    {
        string ruta = CrearArchivoTexto("roto.dll", "texto plano");
        Assert.Throws<RuntimeError>(() => EsPlugin(ruta));
    }

    #endregion

    #region buscar

    [Fact]
    public void Buscar_NoRecursivo_SoloNivelSuperior()
    {
        string raiz = Path.Combine(_temp, "buscar_no_rec");
        string sub = Path.Combine(raiz, "sub");
        Directory.CreateDirectory(sub);
        File.Copy(RutaSampleV1, Path.Combine(raiz, "SamplePlugin.dll"));
        File.Copy(RutaSampleV2, Path.Combine(sub, "SamplePlugin.dll"));
        File.WriteAllText(Path.Combine(raiz, "ignorado.txt"), "no es dll");

        var resultado = Lista(InspectorPlugin.Buscar([S(raiz)]));
        Assert.Single(resultado);
        Assert.Equal("SamplePlugin.dll", Path.GetFileName(Str(Get(resultado[0], "ruta"))));
        Assert.Equal("1.0.0", Str(Get(resultado[0], "version")));
        Assert.True(Bool(Get(resultado[0], "esPlugin")));
        Assert.True(EsNulo(Get(resultado[0], "error")));
    }

    [Fact]
    public void Buscar_Recursivo_IncluyeSubcarpetasYOrdenaPorRuta()
    {
        string raiz = Path.Combine(_temp, "buscar_rec");
        string sub = Path.Combine(raiz, "sub");
        Directory.CreateDirectory(sub);
        File.Copy(RutaSampleV1, Path.Combine(raiz, "SamplePlugin.dll"));
        File.Copy(RutaSampleV2, Path.Combine(sub, "SamplePlugin.dll"));

        var resultado = Lista(InspectorPlugin.Buscar([S(raiz), B(true)]));
        Assert.Equal(2, resultado.Count);
        var rutas = resultado.Select(r => Str(Get(r, "ruta"))).ToList();
        Assert.Equal(rutas.OrderBy(r => r, StringComparer.Ordinal).ToList(), rutas);
        Assert.Contains(resultado, r => Str(Get(r, "version")) == "1.0.0");
        Assert.Contains(resultado, r => Str(Get(r, "version")) == "1.1.0");
    }

    [Fact]
    public void Buscar_ArchivoDanadoSeReportaSinAbortar()
    {
        string raiz = Path.Combine(_temp, "buscar_roto");
        Directory.CreateDirectory(raiz);
        File.WriteAllText(Path.Combine(raiz, "falso.dll"), "no es PE");
        File.Copy(RutaSampleV1, Path.Combine(raiz, "SamplePlugin.dll"));

        var resultado = Lista(InspectorPlugin.Buscar([S(raiz)]));
        Assert.Equal(2, resultado.Count);
        var roto = resultado.Single(r => Path.GetFileName(Str(Get(r, "ruta"))) == "falso.dll");
        var valido = resultado.Single(r => Path.GetFileName(Str(Get(r, "ruta"))) == "SamplePlugin.dll");

        Assert.False(EsNulo(Get(roto, "error")));
        Assert.Contains("no es un binario PE válido", Str(Get(roto, "error")));
        Assert.False(Bool(Get(roto, "administrado")));
        Assert.False(Bool(Get(roto, "esPlugin")));
        Assert.Equal(0, Num(Get(roto, "funciones")));

        Assert.True(EsNulo(Get(valido, "error")));
        Assert.True(Bool(Get(valido, "esPlugin")));
    }

    [Fact]
    public void Buscar_BibliotecaNativa_SeReportaComoNoAdministrada()
    {
        string raiz = Path.Combine(_temp, "buscar_nativa");
        Directory.CreateDirectory(raiz);
        string origen = CrearPeNativoMinimo("nativa.dll");
        File.Copy(origen, Path.Combine(raiz, "nativa.dll"));

        var resultado = Lista(InspectorPlugin.Buscar([S(raiz)]));
        Assert.Single(resultado);
        Assert.False(Bool(Get(resultado[0], "administrado")));
        Assert.False(Bool(Get(resultado[0], "esPlugin")));
        Assert.Equal(0, Num(Get(resultado[0], "funciones")));
        Assert.True(EsNulo(Get(resultado[0], "error")));
    }

    [Fact]
    public void Buscar_CarpetaVaciaDevuelveListaVacia()
    {
        string raiz = Path.Combine(_temp, "buscar_vacia");
        Directory.CreateDirectory(raiz);
        Assert.Empty(Lista(InspectorPlugin.Buscar([S(raiz)])));
    }

    [Fact]
    public void Buscar_CarpetaInexistente_LanzaRuntimeError()
    {
        var ex = Assert.Throws<RuntimeError>(() => InspectorPlugin.Buscar([S(Path.Combine(_temp, "no_existe"))]));
        Assert.Contains("No se encuentra la carpeta", ex.Message);
    }

    #endregion

    #region localizar

    private sealed class CarpetaTrabajo : IDisposable
    {
        private readonly string _cwdAnterior;
        public string Cwd { get; }
        public string Lib { get; }
        private readonly List<string> _archivosLib = new();

        public CarpetaTrabajo(string temp)
        {
            _cwdAnterior = Directory.GetCurrentDirectory();
            string cwd = Path.Combine(temp, "cwd_" + Guid.NewGuid().ToString("N")[..8]);
            Directory.CreateDirectory(cwd);
            Lib = Path.Combine(AppContext.BaseDirectory, "lib");
            Directory.CreateDirectory(Lib);
            Directory.SetCurrentDirectory(cwd);
            // En macOS /var es un enlace a /private/var: getcwd devuelve la ruta canónica
            // y es la que inspector.localizar() reporta; se normaliza aquí para comparar.
            Cwd = Path.GetFullPath(Directory.GetCurrentDirectory());
        }

        public string CrearLib(string nombre, byte[] contenido)
        {
            string ruta = Path.Combine(Lib, nombre);
            File.WriteAllBytes(ruta, contenido);
            _archivosLib.Add(ruta);
            return ruta;
        }

        public void Dispose()
        {
            Directory.SetCurrentDirectory(_cwdAnterior);
            foreach (string archivo in _archivosLib)
            {
                try { if (File.Exists(archivo)) File.Delete(archivo); } catch { /* mejor esfuerzo */ }
            }
            try
            {
                if (Directory.Exists(Lib) && !Directory.EnumerateFileSystemEntries(Lib).Any())
                    Directory.Delete(Lib);
            }
            catch { /* mejor esfuerzo */ }
        }
    }

    [Fact]
    public void Localizar_DosCopiasEnCarpetasDistintas_GanadorYSuplanta()
    {
        string nombre = "loc_" + Guid.NewGuid().ToString("N")[..8];
        using var trabajo = new CarpetaTrabajo(_temp);
        string cwdDll = Path.Combine(trabajo.Cwd, nombre + ".dll");
        File.Copy(RutaSampleV1, cwdDll);
        trabajo.CrearLib(nombre + ".dll", File.ReadAllBytes(RutaSampleV2));

        var resultado = Lista(InspectorPlugin.Localizar([S(nombre)]));
        Assert.Equal(2, resultado.Count);

        var ganador = resultado[0];
        Assert.Equal(Path.GetFullPath(cwdDll), Str(Get(ganador, "ruta")));
        Assert.Equal("plugin", Str(Get(ganador, "tipo")));
        Assert.True(Bool(Get(ganador, "ganador")));
        Assert.False(Bool(Get(ganador, "oculto")));
        Assert.True(Bool(Get(ganador, "suplanta")));
        Assert.Equal(new FileInfo(cwdDll).Length, Num(Get(ganador, "tamano")));
        Assert.Equal(Sha256Archivo(cwdDll), Str(Get(ganador, "sha256")));

        var oculto = resultado[1];
        Assert.StartsWith(Path.GetFullPath(trabajo.Lib), Str(Get(oculto, "ruta")));
        Assert.False(Bool(Get(oculto, "ganador")));
        Assert.True(Bool(Get(oculto, "oculto")));
        Assert.False(Bool(Get(oculto, "suplanta")));
        Assert.Equal(Sha256Archivo(RutaSampleV2), Str(Get(oculto, "sha256")));
    }

    [Fact]
    public void Localizar_LatLocalSuplantaDllInstalado()
    {
        string nombre = "loc_" + Guid.NewGuid().ToString("N")[..8];
        using var trabajo = new CarpetaTrabajo(_temp);
        string cwdLat = Path.Combine(trabajo.Cwd, nombre + ".lat");
        File.WriteAllText(cwdLat, "# script local que suplanta al plugin");
        trabajo.CrearLib(nombre + ".dll", File.ReadAllBytes(RutaSampleV1));

        var resultado = Lista(InspectorPlugin.Localizar([S(nombre)]));
        Assert.Equal(2, resultado.Count);

        var ganador = resultado[0];
        Assert.Equal(Path.GetFullPath(cwdLat), Str(Get(ganador, "ruta")));
        Assert.Equal("script", Str(Get(ganador, "tipo")));
        Assert.True(Bool(Get(ganador, "ganador")));
        Assert.False(Bool(Get(ganador, "oculto")));
        Assert.True(Bool(Get(ganador, "suplanta")));
        Assert.Equal(Sha256Archivo(cwdLat), Str(Get(ganador, "sha256")));

        var oculto = resultado[1];
        Assert.Equal("plugin", Str(Get(oculto, "tipo")));
        Assert.False(Bool(Get(oculto, "ganador")));
        Assert.True(Bool(Get(oculto, "oculto")));
        Assert.False(Bool(Get(oculto, "suplanta")));
    }

    [Fact]
    public void Localizar_SoloEnLib_EsGanadorSinSuplantacion()
    {
        string nombre = "loc_" + Guid.NewGuid().ToString("N")[..8];
        using var trabajo = new CarpetaTrabajo(_temp);
        trabajo.CrearLib(nombre + ".dll", File.ReadAllBytes(RutaSampleV1));

        var resultado = Lista(InspectorPlugin.Localizar([S(nombre)]));
        Assert.Single(resultado);
        var unico = resultado[0];
        Assert.True(Bool(Get(unico, "ganador")));
        Assert.False(Bool(Get(unico, "oculto")));
        Assert.False(Bool(Get(unico, "suplanta")));
        Assert.Equal("plugin", Str(Get(unico, "tipo")));
    }

    [Fact]
    public void Localizar_ExtensionExplicita_SoloBuscaEsaExtension()
    {
        string nombre = "loc_" + Guid.NewGuid().ToString("N")[..8];
        using var trabajo = new CarpetaTrabajo(_temp);
        File.WriteAllText(Path.Combine(trabajo.Cwd, nombre + ".lat"), "# local");
        File.Copy(RutaSampleV1, Path.Combine(trabajo.Cwd, nombre + ".dll"));
        trabajo.CrearLib(nombre + ".dll", File.ReadAllBytes(RutaSampleV2));

        var soloLat = Lista(InspectorPlugin.Localizar([S(nombre + ".lat")]));
        Assert.Single(soloLat);
        Assert.Equal("script", Str(Get(soloLat[0], "tipo")));
        Assert.True(Bool(Get(soloLat[0], "ganador")));
        Assert.False(Bool(Get(soloLat[0], "suplanta")));

        var soloDll = Lista(InspectorPlugin.Localizar([S(nombre + ".dll")]));
        Assert.Equal(2, soloDll.Count);
        Assert.All(soloDll, e => Assert.Equal("plugin", Str(Get(e, "tipo"))));
        Assert.True(Bool(Get(soloDll[0], "ganador")));
        Assert.True(Bool(Get(soloDll[1], "oculto")));
    }

    [Fact]
    public void Localizar_NombreInexistente_DevuelveListaVacia()
    {
        using var trabajo = new CarpetaTrabajo(_temp);
        var resultado = Lista(InspectorPlugin.Localizar([S("modulo_que_no_existe_" + Guid.NewGuid().ToString("N"))]));
        Assert.Empty(resultado);
    }

    #endregion

    #region cargados y latino

    [Fact]
    public void Cargados_InspectorEnAppDomain_SinRegistrarEnInterprete()
    {
        string rutaInspector = Path.GetFullPath(typeof(InspectorPlugin).Assembly.Location);
        var interp = new Interpreter();
        var lista = Lista(InspectorPlugin.Cargados(interp, []));
        var entrada = lista.Single(e => string.Equals(Str(Get(e, "ruta")), rutaInspector, StringComparison.OrdinalIgnoreCase));
        Assert.Equal("inspector", Str(Get(entrada, "nombre")));
        Assert.Equal("inspector", Str(Get(entrada, "ensamblado")));
        Assert.Equal("1.0.0", Str(Get(entrada, "version")));
        Assert.False(Bool(Get(entrada, "enInterprete")));
        Assert.Equal(0, Num(Get(entrada, "registradas")));
        Assert.Equal(14, Num(Get(entrada, "total")));
    }

    [Fact]
    public void Cargados_InspectorRegistradoEnInterprete_EnInterpreteVerdadero()
    {
        string rutaInspector = Path.GetFullPath(typeof(InspectorPlugin).Assembly.Location);
        var interp = new Interpreter();
        var modulo = new LatinoDictionary(new Dictionary<LatinoObject, LatinoObject>(LatinoObjectComparer.Instance));
        foreach (string nombre in NombresFuncionesInspector())
            modulo.Pairs[new LatinoString(nombre)] = new LatinoBoolean(true);
        interp.Globals.Define("inspector", modulo);

        var lista = Lista(InspectorPlugin.Cargados(interp, []));
        var entrada = lista.Single(e => string.Equals(Str(Get(e, "ruta")), rutaInspector, StringComparison.OrdinalIgnoreCase));
        Assert.True(Bool(Get(entrada, "enInterprete")));
        Assert.Equal(14, Num(Get(entrada, "registradas")));
        Assert.Equal(14, Num(Get(entrada, "total")));
    }

    [Fact]
    public void Cargados_RegistroParcial_CuentaRegistradasYEstaEnInterprete()
    {
        string rutaInspector = Path.GetFullPath(typeof(InspectorPlugin).Assembly.Location);
        var interp = new Interpreter();
        var modulo = new LatinoDictionary(new Dictionary<LatinoObject, LatinoObject>(LatinoObjectComparer.Instance));
        modulo.Pairs[new LatinoString("examinar")] = new LatinoBoolean(true);
        interp.Globals.Define("inspector", modulo);

        var lista = Lista(InspectorPlugin.Cargados(interp, []));
        var entrada = lista.Single(e => string.Equals(Str(Get(e, "ruta")), rutaInspector, StringComparison.OrdinalIgnoreCase));
        Assert.True(Bool(Get(entrada, "enInterprete")));
        Assert.Equal(1, Num(Get(entrada, "registradas")));
        Assert.Equal(14, Num(Get(entrada, "total")));
    }

    [Fact]
    public void Cargados_NoListaEnsambladosSinFuncionesDePlugin()
    {
        var interp = new Interpreter();
        var nombres = Lista(InspectorPlugin.Cargados(interp, [])).Select(e => Str(Get(e, "nombre"))).ToList();
        Assert.DoesNotContain("Latino.Core", nombres);
        Assert.DoesNotContain("Latino.Inspector.Tests", nombres);
        Assert.DoesNotContain("TrapPlugin", nombres);
        Assert.DoesNotContain("SamplePlugin", nombres);
    }

    [Fact]
    public void Latino_DevuelveDatosDelEntornoCore()
    {
        var info = InspectorPlugin.Latino([]);
        Assert.Equal(7, ((LatinoDictionary)info).Pairs.Count);
        Assert.Equal("1.0.81", Str(Get(info, "versionCore")));
        Assert.StartsWith("1.0.81", Str(Get(info, "versionCoreCompleta")), StringComparison.Ordinal);
        Assert.Contains(".NET", Str(Get(info, "dotnet")));
        Assert.False(string.IsNullOrWhiteSpace(Str(Get(info, "so"))));
        Assert.False(string.IsNullOrWhiteSpace(Str(Get(info, "arquitectura"))));
        Assert.Equal(IntPtr.Size * 8, Num(Get(info, "bits")));
        Assert.Equal(AppContext.BaseDirectory, Str(Get(info, "baseDir")));
    }

    #endregion

    #region compatible

    [Fact]
    public void Compatible_PluginActual_EsCompatible()
    {
        var res = Compatible(RutaSampleV1);
        Assert.True(Bool(Get(res, "compatible")));
        Assert.Equal("1.0.81", Str(Get(res, "coreRequerido")));
        Assert.Equal("1.0.81", Str(Get(res, "coreActual")));
        Assert.Empty(Lista(Get(res, "motivos")));
    }

    [Fact]
    public void Compatible_PluginFuturo_EsIncompatiblePorVersion()
    {
        var res = Compatible(RutaFuture);
        Assert.False(Bool(Get(res, "compatible")));
        Assert.Equal("9.0.0", Str(Get(res, "coreRequerido")));
        Assert.Equal("1.0.81", Str(Get(res, "coreActual")));
        var motivos = Lista(Get(res, "motivos")).Select(Str).ToList();
        Assert.Single(motivos);
        Assert.Contains("9.0.0", motivos[0]);
        Assert.Contains("1.0.81", motivos[0]);
    }

    [Fact]
    public void Compatible_EnsambladoSinFunciones_EsIncompatible()
    {
        var res = Compatible(RutaTercero);
        Assert.False(Bool(Get(res, "compatible")));
        Assert.True(EsNulo(Get(res, "coreRequerido")));
        Assert.NotEmpty(Lista(Get(res, "motivos")));
    }

    [Fact]
    public void Compatible_BibliotecaNativa_EsIncompatible()
    {
        var res = Compatible(CrearPeNativoMinimo());
        Assert.False(Bool(Get(res, "compatible")));
        Assert.True(EsNulo(Get(res, "coreRequerido")));
        var motivos = Lista(Get(res, "motivos")).Select(Str).ToList();
        Assert.Contains(motivos, m => m.Contains("no es un ensamblado administrado", StringComparison.Ordinal));
    }

    #endregion

    #region Validación de aridad y tipos

    [Fact]
    public void Validacion_AridadIncorrecta_LanzaRuntimeError()
    {
        var ex1 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Examinar([]));
        Assert.Contains("acepta exactamente 1 argumento", ex1.Message);

        var ex2 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Examinar([S("a"), S("b")]));
        Assert.Contains("acepta exactamente 1 argumento", ex2.Message);

        var ex3 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Comparar([S("a")]));
        Assert.Contains("acepta exactamente 2 argumentos", ex3.Message);

        var ex4 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Latino([S("x")]));
        Assert.Contains("acepta exactamente 0 argumentos", ex4.Message);

        var ex5 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Documentar([]));
        Assert.Contains("entre 1 y 2 argumentos", ex5.Message);

        var ex6 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Buscar([]));
        Assert.Contains("entre 1 y 2 argumentos", ex6.Message);

        var ex7 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Cargados(new Interpreter(), [S("x")]));
        Assert.Contains("acepta exactamente 0 argumentos", ex7.Message);
    }

    [Fact]
    public void Validacion_TiposIncorrectos_LanzaRuntimeError()
    {
        var ex1 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Examinar([N(123)]));
        Assert.Contains("'ref' debe ser cadena", ex1.Message);

        var ex2 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Version([LatinoNull.Instance]));
        Assert.Contains("'ref' debe ser cadena", ex2.Message);

        var ex3 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Buscar([S(_temp), S("no-logico")]));
        Assert.Contains("'recursivo' debe ser logico", ex3.Message);

        var ex4 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Documentar([S(RutaSampleV1), N(1)]));
        Assert.Contains("'formato' debe ser cadena", ex4.Message);

        var ex5 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Localizar([B(true)]));
        Assert.Contains("'nombre' debe ser cadena", ex5.Message);

        var ex6 = Assert.Throws<RuntimeError>(() => InspectorPlugin.Comparar([S(RutaSampleV1), B(false)]));
        Assert.Contains("'refNueva' debe ser cadena", ex6.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Validacion_ReferenciaVacia_LanzaRuntimeError(string valor)
    {
        var ex = Assert.Throws<RuntimeError>(() => InspectorPlugin.Examinar([S(valor)]));
        Assert.Contains("no puede estar vacío", ex.Message);
    }

    [Theory]
    [InlineData("examinar")]
    [InlineData("version")]
    [InlineData("funciones")]
    [InlineData("referencias")]
    [InlineData("esPlugin")]
    [InlineData("huella")]
    [InlineData("localizar")]
    [InlineData("compatible")]
    [InlineData("capacidades")]
    public void Validacion_TodasLasFuncionesDeUnArgumentoExigenCadena(string fn)
    {
        LatinoObject Invocar(LatinoObject arg) => fn switch
        {
            "examinar" => InspectorPlugin.Examinar([arg]),
            "version" => InspectorPlugin.Version([arg]),
            "funciones" => InspectorPlugin.Funciones([arg]),
            "referencias" => InspectorPlugin.Referencias([arg]),
            "esPlugin" => InspectorPlugin.EsPlugin([arg]),
            "huella" => InspectorPlugin.Huella([arg]),
            "localizar" => InspectorPlugin.Localizar([arg]),
            "compatible" => InspectorPlugin.Compatible([arg]),
            "capacidades" => InspectorPlugin.Capacidades([arg]),
            _ => throw new InvalidOperationException(fn)
        };
        var ex = Assert.Throws<RuntimeError>(() => Invocar(N(42)));
        Assert.Contains("debe ser cadena", ex.Message);
    }

    [Fact]
    public void Validacion_BuscarConCarpetaQueEsArchivo_LanzaRuntimeError()
    {
        string ruta = CrearArchivoTexto("archivo.txt", "x");
        var ex = Assert.Throws<RuntimeError>(() => InspectorPlugin.Buscar([S(ruta)]));
        Assert.Contains("No se encuentra la carpeta", ex.Message);
    }

    #endregion
}
