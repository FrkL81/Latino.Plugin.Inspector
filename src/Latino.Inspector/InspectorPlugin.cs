using System.Reflection;
using System.Runtime.InteropServices;
using Latino.Core.Runtime;
using Latino.Core.Types;

namespace Latino.Inspector;

/// <summary>
/// API pública del plugin inspector.dll (14 funciones camelCase estrictas, SPEC §4).
/// Inspecciona plugins .dll desde metadatos sin cargarlos ni ejecutarlos.
/// </summary>
public static class InspectorPlugin
{
    #region Validación

    private static bool EsNulo(LatinoObject? valor) => valor is null || ReferenceEquals(valor, LatinoNull.Instance);

    private static void ValidarAridad(string fn, List<LatinoObject> args, int min, int max)
    {
        if (args.Count < min || args.Count > max)
        {
            string rango = min == max
                ? $"exactamente {min}"
                : $"entre {min} y {max}";
            throw new RuntimeError(null!,
                $"inspector.{fn}() acepta {rango} argumento{(max == 1 ? "" : "s")} (se recibieron {args.Count}).");
        }
    }

    private static RuntimeError ErrorTipo(string fn, string parametro, string esperado, LatinoObject? recibido) =>
        new(null!,
            $"inspector.{fn}(): '{parametro}' debe ser {esperado} (se recibió {(recibido is null ? "nulo" : recibido.TypeName)}).");

    private static string ExigirCadena(string fn, string parametro, LatinoObject? valor)
    {
        if (EsNulo(valor)) throw ErrorTipo(fn, parametro, "cadena", valor);
        if (valor is not LatinoString s) throw ErrorTipo(fn, parametro, "cadena", valor);
        return s.Value;
    }

    private static bool ExigirLogico(string fn, string parametro, LatinoObject? valor)
    {
        if (EsNulo(valor)) throw ErrorTipo(fn, parametro, "logico", valor);
        if (valor is not LatinoBoolean b) throw ErrorTipo(fn, parametro, "logico", valor);
        return b.Value;
    }

    private static string ExigirCadenaNoVacia(string fn, string parametro, LatinoObject? valor)
    {
        string texto = ExigirCadena(fn, parametro, valor).Trim();
        if (texto.Length == 0)
            throw new RuntimeError(null!, $"inspector.{fn}(): '{parametro}' no puede estar vacío.");
        return texto;
    }

    #endregion

    #region Resolución de refs y búsqueda de módulos

    private static string[] CarpetasBusqueda()
    {
        string baseDir = AppContext.BaseDirectory;
        return
        [
            Path.GetFullPath(Directory.GetCurrentDirectory()),
            Path.GetFullPath(baseDir),
            Path.GetFullPath(Path.Combine(baseDir, "lib"))
        ];
    }

    private static StringComparer ComparadorRutas() =>
        OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
            ? StringComparer.OrdinalIgnoreCase
            : StringComparer.Ordinal;

    /// <summary>
    /// Resuelve el parámetro ref: ruta directa si contiene separador o termina en .dll;
    /// si no, busca &lt;ref&gt;.dll en CWD → BaseDirectory → BaseDirectory/lib (SPEC §5.2).
    /// </summary>
    private static string ResolverRuta(string fn, string referencia)
    {
        string r = referencia.Trim();
        if (r.Length == 0)
            throw new RuntimeError(null!, $"inspector.{fn}(): 'ref' no puede estar vacío.");

        bool rutaDirecta = r.Contains('/') || r.Contains('\\') ||
                           r.EndsWith(".dll", StringComparison.OrdinalIgnoreCase);

        if (rutaDirecta)
        {
            string completa;
            try
            {
                completa = Path.GetFullPath(r);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                throw new RuntimeError(null!, $"inspector.{fn}(): ruta inválida '{r}' ({ex.Message}).");
            }
            if (!File.Exists(completa))
                throw new RuntimeError(null!, $"No se encuentra el archivo: {completa}");
            return completa;
        }

        foreach (string baseDir in CarpetasBusqueda())
        {
            string candidato = Path.Combine(baseDir, r + ".dll");
            if (File.Exists(candidato))
                return Path.GetFullPath(candidato);
        }

        throw new RuntimeError(null!,
            $"No se encuentra el plugin '{r}'. Se buscó '{r}.dll' en el directorio actual, " +
            "el directorio base de la aplicación y su subcarpeta lib/.");
    }

    private static string ResolverArchivoDirecto(string fn, string ruta)
    {
        string completa;
        try
        {
            completa = Path.GetFullPath(ruta);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new RuntimeError(null!, $"inspector.{fn}(): ruta inválida '{ruta}' ({ex.Message}).");
        }
        if (!File.Exists(completa))
            throw new RuntimeError(null!, $"No se encuentra el archivo: {completa}");
        return completa;
    }

    /// <summary>
    /// Resuelve ref para inspector.funciones y inspector.documentar: acepta módulos .lat y
    /// ensamblados .dll. Con nombre sin ruta ni extensión sigue el orden exacto de incluir()
    /// (CWD → BaseDirectory → BaseDirectory/lib, probando .lat antes que .dll).
    /// </summary>
    private static (string Ruta, bool EsLat) ResolverRecursoDocumentable(string fn, string referencia)
    {
        string r = referencia.Trim();
        if (r.Length == 0)
            throw new RuntimeError(null!, $"inspector.{fn}(): 'ref' no puede estar vacío.");

        if (r.EndsWith(".lat", StringComparison.OrdinalIgnoreCase))
            return (ResolverArchivoDirecto(fn, r), true);
        if (r.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            return (ResolverArchivoDirecto(fn, r), false);

        bool tieneSeparador = r.Contains('/') || r.Contains('\\');
        bool tieneExtension = Path.HasExtension(r);
        string[] candidatos = tieneExtension ? [r] : [r + ".lat", r + ".dll"];

        if (tieneSeparador)
        {
            foreach (string candidato in candidatos)
            {
                string completa;
                try
                {
                    completa = Path.GetFullPath(candidato);
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                {
                    throw new RuntimeError(null!, $"inspector.{fn}(): ruta inválida '{candidato}' ({ex.Message}).");
                }
                if (File.Exists(completa))
                    return (completa, completa.EndsWith(".lat", StringComparison.OrdinalIgnoreCase));
            }
            throw new RuntimeError(null!, $"No se encuentra el archivo: {Path.GetFullPath(candidatos[0])}");
        }

        foreach (string baseDir in CarpetasBusqueda())
        {
            foreach (string candidato in candidatos)
            {
                string ruta = Path.GetFullPath(Path.Combine(baseDir, candidato));
                if (File.Exists(ruta))
                    return (ruta, ruta.EndsWith(".lat", StringComparison.OrdinalIgnoreCase));
            }
        }

        throw new RuntimeError(null!,
            $"No se encuentra el módulo '{r}'. Se buscó '{r}.lat' y '{r}.dll' en el directorio actual, " +
            "el directorio base de la aplicación y su subcarpeta lib/.");
    }

    #endregion

    #region 1. Consulta (7)

    [LatinoExtension("inspector.examinar",
        Args = "ref",
        Help = "Inspecciona un plugin o ensamblado .dll sin cargarlo en el proceso y devuelve su ficha completa.",
        Returns = "diccionario")]
    public static LatinoObject Examinar(List<LatinoObject> args)
    {
        ValidarAridad("examinar", args, 1, 1);
        string referencia = ExigirCadena("examinar", "ref", args[0]);
        var inspeccion = PeMetadataInspector.Inspeccionar(ResolverRuta("examinar", referencia));
        return inspeccion.AExaminar();
    }

    [LatinoExtension("inspector.version",
        Args = "ref",
        Help = "Devuelve la versión semántica del plugin sin el sufijo +commit, o nulo si no está disponible.",
        Returns = "cadena")]
    public static LatinoObject Version(List<LatinoObject> args)
    {
        ValidarAridad("version", args, 1, 1);
        string referencia = ExigirCadena("version", "ref", args[0]);
        var inspeccion = PeMetadataInspector.Inspeccionar(ResolverRuta("version", referencia));
        return InspectorValores.CadenaONulo(inspeccion.Version);
    }

    [LatinoExtension("inspector.funciones",
        Args = "ref",
        Help = "Lista las funciones que incluir() registraría para el plugin (.dll), o las funciones y métodos exportados por un módulo .lat.",
        Returns = "lista")]
    public static LatinoObject Funciones(List<LatinoObject> args)
    {
        ValidarAridad("funciones", args, 1, 1);
        string referencia = ExigirCadena("funciones", "ref", args[0]);
        var (ruta, esLat) = ResolverRecursoDocumentable("funciones", referencia);
        if (esLat)
            return LatSourceInspector.AFunciones(LatSourceInspector.Inspeccionar(ruta));
        var inspeccion = PeMetadataInspector.Inspeccionar(ruta);
        return inspeccion.AFunciones();
    }

    [LatinoExtension("inspector.referencias",
        Args = "ref",
        Help = "Lista los ensamblados referenciados por el plugin, clasificados como bcl, latino o tercero.",
        Returns = "lista")]
    public static LatinoObject Referencias(List<LatinoObject> args)
    {
        ValidarAridad("referencias", args, 1, 1);
        string referencia = ExigirCadena("referencias", "ref", args[0]);
        var inspeccion = PeMetadataInspector.Inspeccionar(ResolverRuta("referencias", referencia));
        return inspeccion.AReferencias();
    }

    [LatinoExtension("inspector.esPlugin",
        Args = "ref",
        Help = "Devuelve cierto si el archivo es un ensamblado administrado que exporta al menos una función válida de plugin.",
        Returns = "logico")]
    public static LatinoObject EsPlugin(List<LatinoObject> args)
    {
        ValidarAridad("esPlugin", args, 1, 1);
        string referencia = ExigirCadena("esPlugin", "ref", args[0]);
        var inspeccion = PeMetadataInspector.Inspeccionar(ResolverRuta("esPlugin", referencia));
        return new LatinoBoolean(inspeccion.EsPlugin);
    }

    [LatinoExtension("inspector.huella",
        Args = "ref",
        Help = "Calcula la huella SHA-256 del archivo en hexadecimal minúsculo.",
        Returns = "cadena")]
    public static LatinoObject Huella(List<LatinoObject> args)
    {
        ValidarAridad("huella", args, 1, 1);
        string referencia = ExigirCadena("huella", "ref", args[0]);
        string ruta = ResolverRuta("huella", referencia);
        return new LatinoString(PeMetadataInspector.CalcularSha256(ruta));
    }

    [LatinoExtension("inspector.buscar",
        Args = "carpeta, [recursivo]",
        Help = "Recorre una carpeta en busca de archivos .dll y devuelve un resumen de cada uno sin abortar ante archivos dañados.",
        Returns = "lista")]
    public static LatinoObject Buscar(List<LatinoObject> args)
    {
        ValidarAridad("buscar", args, 1, 2);
        string carpeta = ExigirCadenaNoVacia("buscar", "carpeta", args[0]);
        bool recursivo = args.Count == 2 && ExigirLogico("buscar", "recursivo", args[1]);

        string carpetaCompleta;
        try
        {
            carpetaCompleta = Path.GetFullPath(carpeta);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new RuntimeError(null!, $"inspector.buscar(): ruta de carpeta inválida '{carpeta}' ({ex.Message}).");
        }
        if (!Directory.Exists(carpetaCompleta))
            throw new RuntimeError(null!, $"No se encuentra la carpeta: {carpetaCompleta}");

        List<string> rutas;
        try
        {
            SearchOption opcion = recursivo ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;
            rutas = Directory.EnumerateFiles(carpetaCompleta, "*", opcion)
                .Where(f => string.Equals(Path.GetExtension(f), ".dll", StringComparison.OrdinalIgnoreCase))
                .Select(Path.GetFullPath)
                .OrderBy(f => f, StringComparer.Ordinal)
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new RuntimeError(null!, $"No se puede recorrer la carpeta '{carpetaCompleta}': {ex.Message}");
        }

        var lista = new List<LatinoObject>(rutas.Count);
        foreach (string ruta in rutas)
        {
            try
            {
                var inspeccion = PeMetadataInspector.Inspeccionar(ruta);
                lista.Add(InspectorValores.Dic(
                    ("ruta", new LatinoString(inspeccion.Ruta)),
                    ("nombre", new LatinoString(inspeccion.Nombre)),
                    ("version", InspectorValores.CadenaONulo(inspeccion.Version)),
                    ("administrado", new LatinoBoolean(inspeccion.Administrado)),
                    ("esPlugin", new LatinoBoolean(inspeccion.EsPlugin)),
                    ("funciones", new LatinoNumber(inspeccion.Funciones.Count)),
                    ("tamano", new LatinoNumber(inspeccion.Tamano)),
                    ("sha256", new LatinoString(inspeccion.Sha256)),
                    ("error", LatinoNull.Instance)));
            }
            catch (RuntimeError ex)
            {
                long? tamano = null;
                try { tamano = new FileInfo(ruta).Length; } catch { /* mejor esfuerzo */ }
                lista.Add(InspectorValores.Dic(
                    ("ruta", new LatinoString(ruta)),
                    ("nombre", new LatinoString(Path.GetFileNameWithoutExtension(ruta))),
                    ("version", LatinoNull.Instance),
                    ("administrado", new LatinoBoolean(false)),
                    ("esPlugin", new LatinoBoolean(false)),
                    ("funciones", new LatinoNumber(0)),
                    ("tamano", tamano is null ? LatinoNull.Instance : new LatinoNumber(tamano.Value)),
                    ("sha256", LatinoNull.Instance),
                    ("error", new LatinoString(ex.Message))));
            }
        }
        return new LatinoList(lista);
    }

    #endregion

    #region 2. Entorno de ejecución (3)

    private static bool EstaRegistrada(Interpreter interp, FuncionInfo funcion)
    {
        if (funcion.Modulo is null)
            return interp.Globals.GetAt(funcion.Nombre) is not null;

        if (interp.Globals.GetAt(funcion.Modulo) is not LatinoDictionary modulo)
            return false;

        int punto = funcion.Nombre.IndexOf('.');
        string metodo = punto >= 0 ? funcion.Nombre[(punto + 1)..] : funcion.Nombre;
        return modulo.Pairs.ContainsKey(new LatinoString(metodo));
    }

    [LatinoExtension("inspector.cargados",
        Args = "",
        Help = "Lista los plugins cargados en el proceso actual y si están registrados en el intérprete.",
        Returns = "lista")]
    public static LatinoObject Cargados(Interpreter interp, List<LatinoObject> args)
    {
        ValidarAridad("cargados", args, 0, 0);

        var entradas = new List<(string Nombre, string Ruta, LatinoDictionary Ficha)>();
        foreach (Assembly ensamblado in AppDomain.CurrentDomain.GetAssemblies())
        {
            string? ubicacion;
            try
            {
                ubicacion = ensamblado.Location;
            }
            catch (NotSupportedException)
            {
                continue;
            }
            if (string.IsNullOrEmpty(ubicacion) || !File.Exists(ubicacion)) continue;

            Inspeccion inspeccion;
            try
            {
                inspeccion = PeMetadataInspector.Inspeccionar(ubicacion);
            }
            catch (RuntimeError)
            {
                continue;
            }
            if (!inspeccion.Administrado || inspeccion.Funciones.Count == 0) continue;

            int registradas = 0;
            foreach (FuncionInfo funcion in inspeccion.Funciones)
            {
                if (EstaRegistrada(interp, funcion)) registradas++;
            }

            var ficha = InspectorValores.Dic(
                ("nombre", new LatinoString(inspeccion.Nombre)),
                ("ensamblado", InspectorValores.CadenaONulo(inspeccion.Ensamblado)),
                ("version", InspectorValores.CadenaONulo(inspeccion.Version)),
                ("ruta", new LatinoString(inspeccion.Ruta)),
                ("enInterprete", new LatinoBoolean(registradas > 0)),
                ("registradas", new LatinoNumber(registradas)),
                ("total", new LatinoNumber(inspeccion.Funciones.Count)));
            entradas.Add((inspeccion.Nombre, inspeccion.Ruta, ficha));
        }

        entradas.Sort((a, b) =>
        {
            int c = string.CompareOrdinal(a.Nombre, b.Nombre);
            return c != 0 ? c : string.CompareOrdinal(a.Ruta, b.Ruta);
        });
        return new LatinoList(entradas.Select(e => (LatinoObject)e.Ficha).ToList());
    }

    [LatinoExtension("inspector.localizar",
        Args = "nombre",
        Help = "Muestra todos los candidatos .lat/.dll en el orden exacto de incluir(), señalando ganador, ocultos y suplantación.",
        Returns = "lista")]
    public static LatinoObject Localizar(List<LatinoObject> args)
    {
        ValidarAridad("localizar", args, 1, 1);
        string nombre = ExigirCadenaNoVacia("localizar", "nombre", args[0]);

        var candidatos = new List<string>();
        if (Path.HasExtension(nombre))
        {
            candidatos.Add(nombre);
        }
        else
        {
            candidatos.Add(nombre + ".lat");
            candidatos.Add(nombre + ".dll");
        }

        string[] bases = CarpetasBusqueda();
        string cwd = bases[0];
        StringComparer comparador = ComparadorRutas();
        var vistos = new HashSet<string>(comparador);
        var encontrados = new List<(string Ruta, string Tipo, string BaseDir)>();

        foreach (string baseDir in bases)
        {
            foreach (string candidato in candidatos)
            {
                string ruta = Path.GetFullPath(Path.Combine(baseDir, candidato));
                if (!File.Exists(ruta)) continue;
                if (!vistos.Add(ruta)) continue;
                string tipo = ruta.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ? "plugin" : "script";
                encontrados.Add((ruta, tipo, baseDir));
            }
        }

        if (encontrados.Count == 0)
            return new LatinoList(new List<LatinoObject>());

        var ganador = encontrados[0];
        bool ganadorEnCwd = comparador.Equals(ganador.BaseDir, cwd);
        bool hayPluginOculto = encontrados.Skip(1)
            .Any(e => e.Tipo == "plugin" && !comparador.Equals(e.Ruta, ganador.Ruta));
        bool suplanta = (ganadorEnCwd || ganador.Tipo == "script") && hayPluginOculto;

        var lista = new List<LatinoObject>(encontrados.Count);
        for (int i = 0; i < encontrados.Count; i++)
        {
            var entrada = encontrados[i];
            long tamano = new FileInfo(entrada.Ruta).Length;
            string sha256 = PeMetadataInspector.CalcularSha256(entrada.Ruta);
            lista.Add(InspectorValores.Dic(
                ("ruta", new LatinoString(entrada.Ruta)),
                ("tipo", new LatinoString(entrada.Tipo)),
                ("ganador", new LatinoBoolean(i == 0)),
                ("oculto", new LatinoBoolean(i > 0)),
                ("suplanta", new LatinoBoolean(i == 0 && suplanta)),
                ("tamano", new LatinoNumber(tamano)),
                ("sha256", new LatinoString(sha256))));
        }
        return new LatinoList(lista);
    }

    [LatinoExtension("inspector.latino",
        Args = "",
        Help = "Devuelve información del entorno Latino.NET en ejecución sin depender de Assembly.Location.",
        Returns = "diccionario")]
    public static LatinoObject Latino(List<LatinoObject> args)
    {
        ValidarAridad("latino", args, 0, 0);

        Assembly core = typeof(Interpreter).Assembly;
        string? info = core.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (string.IsNullOrEmpty(info)) info = null;

        string versionCore;
        if (info is not null)
        {
            int mas = info.IndexOf('+');
            versionCore = mas >= 0 ? info[..mas] : info;
        }
        else
        {
            versionCore = PeMetadataInspector.NormalizarVersion(core.GetName().Version);
        }

        return InspectorValores.Dic(
            ("versionCore", new LatinoString(versionCore)),
            ("versionCoreCompleta", InspectorValores.CadenaONulo(info)),
            ("dotnet", new LatinoString(RuntimeInformation.FrameworkDescription)),
            ("so", new LatinoString(RuntimeInformation.OSDescription)),
            ("arquitectura", new LatinoString(RuntimeInformation.OSArchitecture.ToString())),
            ("bits", new LatinoNumber(IntPtr.Size * 8)),
            ("baseDir", new LatinoString(AppContext.BaseDirectory)));
    }

    #endregion

    #region 3. Análisis y documentación (4)

    private static string VersionCoreActual()
    {
        Assembly core = typeof(Interpreter).Assembly;
        string? info = core.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrEmpty(info))
        {
            int mas = info.IndexOf('+');
            return mas >= 0 ? info[..mas] : info;
        }
        return PeMetadataInspector.NormalizarVersion(core.GetName().Version);
    }

    private static bool TryParsearVersion(string? texto, out (int Major, int Minor, int Patch) version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(texto)) return false;
        string[] partes = texto.Split('.');
        if (partes.Length == 0 || !int.TryParse(partes[0], out int major)) return false;
        int minor = 0, patch = 0;
        if (partes.Length > 1 && !int.TryParse(partes[1], out minor)) return false;
        if (partes.Length > 2)
        {
            string tercera = partes[2];
            int guion = tercera.IndexOf('-');
            if (guion >= 0) tercera = tercera[..guion];
            if (!int.TryParse(tercera, out patch)) return false;
        }
        version = (major, minor, patch);
        return true;
    }

    private static bool EsVersionCompatible(string actual, string requerido)
    {
        if (!TryParsearVersion(actual, out var a) || !TryParsearVersion(requerido, out var r))
            return false;
        if (a.Major != r.Major) return false;
        if (a.Minor != r.Minor) return a.Minor > r.Minor;
        return a.Patch >= r.Patch;
    }

    [LatinoExtension("inspector.compatible",
        Args = "ref",
        Help = "Evalúa si el plugin es compatible con la versión actual de Latino.Core.",
        Returns = "diccionario")]
    public static LatinoObject Compatible(List<LatinoObject> args)
    {
        ValidarAridad("compatible", args, 1, 1);
        string referencia = ExigirCadena("compatible", "ref", args[0]);
        var inspeccion = PeMetadataInspector.Inspeccionar(ResolverRuta("compatible", referencia));
        string coreActual = VersionCoreActual();
        var motivos = new List<string>();

        if (!inspeccion.Administrado)
        {
            motivos.Add("El archivo no es un ensamblado administrado (sin metadatos CLI).");
        }
        else
        {
            if (inspeccion.Funciones.Count == 0)
                motivos.Add("El ensamblado no exporta funciones de plugin válidas.");
            if (inspeccion.CoreRequerido is null)
                motivos.Add("El ensamblado no referencia a Latino.Core.");
            else if (!EsVersionCompatible(coreActual, inspeccion.CoreRequerido))
                motivos.Add($"Requiere Latino.Core {inspeccion.CoreRequerido} y la versión actual es {coreActual}.");
        }

        return InspectorValores.Dic(
            ("compatible", new LatinoBoolean(motivos.Count == 0)),
            ("coreRequerido", InspectorValores.CadenaONulo(inspeccion.CoreRequerido)),
            ("coreActual", new LatinoString(coreActual)),
            ("motivos", new LatinoList(motivos.Select(m => (LatinoObject)new LatinoString(m)).ToList())));
    }

    [LatinoExtension("inspector.capacidades",
        Args = "ref",
        Help = "Analiza heurísticamente los metadatos del plugin en busca de indicios de red, procesos, archivos, entorno, carga dinámica y código nativo.",
        Returns = "diccionario")]
    public static LatinoObject Capacidades(List<LatinoObject> args)
    {
        ValidarAridad("capacidades", args, 1, 1);
        string referencia = ExigirCadena("capacidades", "ref", args[0]);
        var inspeccion = PeMetadataInspector.Inspeccionar(ResolverRuta("capacidades", referencia));
        return inspeccion.ACapacidades();
    }

    [LatinoExtension("inspector.comparar",
        Args = "refAnterior, refNueva",
        Help = "Compara dos versiones de un plugin y reporta funciones agregadas, eliminadas y modificadas.",
        Returns = "diccionario")]
    public static LatinoObject Comparar(List<LatinoObject> args)
    {
        ValidarAridad("comparar", args, 2, 2);
        string refAnterior = ExigirCadena("comparar", "refAnterior", args[0]);
        string refNueva = ExigirCadena("comparar", "refNueva", args[1]);

        var anterior = PeMetadataInspector.Inspeccionar(ResolverRuta("comparar", refAnterior));
        var nueva = PeMetadataInspector.Inspeccionar(ResolverRuta("comparar", refNueva));

        var mapaAnterior = anterior.Funciones.ToDictionary(f => f.Nombre, StringComparer.Ordinal);
        var mapaNueva = nueva.Funciones.ToDictionary(f => f.Nombre, StringComparer.Ordinal);

        var agregadas = mapaNueva.Keys
            .Where(n => !mapaAnterior.ContainsKey(n))
            .OrderBy(n => n, StringComparer.Ordinal)
            .Select(n => (LatinoObject)Inspeccion.FuncionADiccionario(mapaNueva[n]))
            .ToList();

        var eliminadas = mapaAnterior.Keys
            .Where(n => !mapaNueva.ContainsKey(n))
            .OrderBy(n => n, StringComparer.Ordinal)
            .Select(n => (LatinoObject)Inspeccion.FuncionADiccionario(mapaAnterior[n]))
            .ToList();

        var modificadas = new List<LatinoObject>();
        foreach (string nombre in mapaAnterior.Keys
                     .Where(mapaNueva.ContainsKey)
                     .OrderBy(n => n, StringComparer.Ordinal))
        {
            FuncionInfo antes = mapaAnterior[nombre];
            FuncionInfo despues = mapaNueva[nombre];
            var campos = new List<LatinoObject>();
            if (!string.Equals(antes.Argumentos, despues.Argumentos, StringComparison.Ordinal))
                campos.Add(new LatinoString("argumentos"));
            if (!string.Equals(antes.Retorno, despues.Retorno, StringComparison.Ordinal))
                campos.Add(new LatinoString("retorno"));
            if (!string.Equals(antes.Ayuda, despues.Ayuda, StringComparison.Ordinal))
                campos.Add(new LatinoString("ayuda"));
            if (campos.Count == 0) continue;

            modificadas.Add(InspectorValores.Dic(
                ("nombre", new LatinoString(nombre)),
                ("camposModificados", new LatinoList(campos)),
                ("antes", Inspeccion.FuncionADiccionario(antes)),
                ("despues", Inspeccion.FuncionADiccionario(despues))));
        }

        return InspectorValores.Dic(
            ("versionAnterior", InspectorValores.CadenaONulo(anterior.Version)),
            ("versionNueva", InspectorValores.CadenaONulo(nueva.Version)),
            ("agregadas", new LatinoList(agregadas)),
            ("eliminadas", new LatinoList(eliminadas)),
            ("modificadas", new LatinoList(modificadas)),
            ("rompe", new LatinoBoolean(eliminadas.Count > 0)));
    }

    [LatinoExtension("inspector.documentar",
        Args = "ref, [formato]",
        Help = "Genera la referencia de API del plugin (.dll) o módulo (.lat) en formato markdown (por defecto), json o latdoc.",
        Returns = "cadena")]
    public static LatinoObject Documentar(List<LatinoObject> args)
    {
        ValidarAridad("documentar", args, 1, 2);
        string referencia = ExigirCadena("documentar", "ref", args[0]);
        string formato = "markdown";
        if (args.Count == 2)
        {
            formato = ExigirCadena("documentar", "formato", args[1]).Trim().ToLowerInvariant();
            if (formato != "markdown" && formato != "json" && formato != "latdoc")
                throw new RuntimeError(null!,
                    $"Formato no soportado: '{formato}'. Usa 'markdown' (por defecto), 'json' o 'latdoc'.");
        }

        var (ruta, esLat) = ResolverRecursoDocumentable("documentar", referencia);
        if (esLat)
        {
            LatDocumento documento = LatSourceInspector.Inspeccionar(ruta);
            string salida = formato == "markdown"
                ? LatSourceInspector.ADocumentoMarkdown(documento)
                : LatSourceInspector.ADocumentoLatDoc(documento);
            return new LatinoString(salida);
        }

        var inspeccion = PeMetadataInspector.Inspeccionar(ruta);
        return new LatinoString(formato == "latdoc" ? inspeccion.ADocumentoLatDoc() : inspeccion.ADocumento(formato));
    }

    #endregion
}
