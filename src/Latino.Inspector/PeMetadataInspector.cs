using System.Collections.Immutable;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Latino.Core.Runtime;
using Latino.Core.Types;

namespace Latino.Inspector;

/// <summary>Función exportada por un plugin, decodificada desde metadatos sin cargar el ensamblado.</summary>
internal sealed record FuncionInfo(
    string Nombre,
    string? Modulo,
    string? Argumentos,
    string? Ayuda,
    string? Retorno);

/// <summary>Ensamblado referenciado por el plugin, clasificado como bcl / latino / tercero.</summary>
internal sealed record ReferenciaInfo(string Nombre, string Version, string Tipo);

/// <summary>Resultado del análisis heurístico de capacidades (indicios, no sandbox).</summary>
internal sealed class CapacidadesInfo
{
    public static readonly string[] Categorias =
    {
        "red", "procesos", "archivos", "entorno", "cargaDinamica", "nativo"
    };

    private readonly Dictionary<string, SortedSet<string>> _indicios =
        Categorias.ToDictionary(c => c, _ => new SortedSet<string>(StringComparer.Ordinal), StringComparer.Ordinal);

    public void Agregar(string categoria, string indicio)
    {
        if (!string.IsNullOrEmpty(indicio) && _indicios.TryGetValue(categoria, out var set))
            set.Add(indicio);
    }

    public IReadOnlyCollection<string> Indicios(string categoria) => _indicios[categoria];

    public bool Detectado(string categoria) => _indicios[categoria].Count > 0;
}

/// <summary>Ficha completa de un archivo inspeccionado estáticamente (PE / metadatos CLI).</summary>
internal sealed class Inspeccion
{
    public required string Ruta { get; init; }
    public required string Nombre { get; init; }
    public required long Tamano { get; init; }
    public required string Sha256 { get; init; }
    public bool Administrado { get; set; }

    public string? Ensamblado { get; set; }
    public string? Version { get; set; }
    public string? VersionCompleta { get; set; }
    public string? VersionEnsamblado { get; set; }
    public string? VersionArchivo { get; set; }
    public string? Commit { get; set; }
    public string? Framework { get; set; }
    public string? CoreRequerido { get; set; }
    public string? Compilacion { get; set; }

    public List<FuncionInfo> Funciones { get; } = new();
    public List<ReferenciaInfo> Referencias { get; } = new();
    public CapacidadesInfo Capacidades { get; } = new();

    public bool EsPlugin => Administrado && Funciones.Count > 0;

    public LatinoDictionary AExaminar() => InspectorValores.Dic(
        ("nombre", new LatinoString(Nombre)),
        ("ensamblado", InspectorValores.CadenaONulo(Ensamblado)),
        ("version", InspectorValores.CadenaONulo(Version)),
        ("versionCompleta", InspectorValores.CadenaONulo(VersionCompleta)),
        ("versionEnsamblado", InspectorValores.CadenaONulo(VersionEnsamblado)),
        ("versionArchivo", InspectorValores.CadenaONulo(VersionArchivo)),
        ("commit", InspectorValores.CadenaONulo(Commit)),
        ("framework", InspectorValores.CadenaONulo(Framework)),
        ("coreRequerido", InspectorValores.CadenaONulo(CoreRequerido)),
        ("ruta", new LatinoString(Ruta)),
        ("tamano", new LatinoNumber(Tamano)),
        ("sha256", new LatinoString(Sha256)),
        ("administrado", new LatinoBoolean(Administrado)),
        ("esPlugin", new LatinoBoolean(EsPlugin)),
        ("compilacion", InspectorValores.CadenaONulo(Compilacion)),
        ("funciones", new LatinoNumber(Funciones.Count)));

    public LatinoList AFunciones() =>
        new(Funciones.Select(f => (LatinoObject)FuncionADiccionario(f)).ToList());

    public static LatinoDictionary FuncionADiccionario(FuncionInfo f) => InspectorValores.Dic(
        ("nombre", new LatinoString(f.Nombre)),
        ("modulo", InspectorValores.CadenaONulo(f.Modulo)),
        ("argumentos", InspectorValores.CadenaONulo(f.Argumentos)),
        ("ayuda", InspectorValores.CadenaONulo(f.Ayuda)),
        ("retorno", InspectorValores.CadenaONulo(f.Retorno)));

    public LatinoList AReferencias() =>
        new(Referencias.Select(r => (LatinoObject)InspectorValores.Dic(
            ("nombre", new LatinoString(r.Nombre)),
            ("version", new LatinoString(r.Version)),
            ("tipo", new LatinoString(r.Tipo)))).ToList());

    public LatinoDictionary ACapacidades()
    {
        var pares = new List<(string, LatinoObject)>();
        foreach (string categoria in CapacidadesInfo.Categorias)
        {
            var indicios = Capacidades.Indicios(categoria)
                .Select(i => (LatinoObject)new LatinoString(i)).ToList();
            pares.Add((categoria, InspectorValores.Dic(
                ("detectado", new LatinoBoolean(indicios.Count > 0)),
                ("indicios", new LatinoList(indicios)))));
        }
        pares.Add(("esHeuristica", new LatinoBoolean(true)));
        pares.Add(("nota", new LatinoString(PeMetadataInspector.NotaHeuristica)));
        return InspectorValores.Dic(pares.ToArray());
    }

    public string ADocumento(string formato)
    {
        if (formato == "markdown") return ADocumentoMarkdown();
        if (formato == "json") return ADocumentoJson();
        throw new RuntimeError(null!,
            $"Formato no soportado: '{formato}'. Usa 'markdown' (por defecto) o 'json'.");
    }

    private static string EscaparCelda(string? valor, bool noDeclarado = false)
    {
        if (valor is null) return noDeclarado ? "no declarado" : "—";
        return valor.Replace("\r\n", " ", StringComparison.Ordinal)
            .Replace('\n', ' ')
            .Replace('\r', ' ')
            .Replace("|", "\\|", StringComparison.Ordinal);
    }

    private string ADocumentoMarkdown()
    {
        var sb = new StringBuilder();
        sb.Append("# ").Append(Nombre);
        if (!string.IsNullOrEmpty(Version)) sb.Append(" v").Append(Version);
        sb.Append('\n').Append('\n');

        if (!Administrado)
        {
            sb.Append("El archivo no es un ensamblado administrado (sin metadatos CLI).").Append('\n').Append('\n');
            sb.Append("- **Ruta:** `").Append(Ruta).Append("`\n");
            sb.Append("- **Tamaño:** ").Append(Tamano).Append(" bytes\n");
            sb.Append("- **SHA-256:** `").Append(Sha256).Append("`\n");
            return sb.ToString();
        }

        sb.Append("- **Ensamblado:** `").Append(Ensamblado ?? Nombre).Append("`\n");
        sb.Append("- **Versión:** ").Append(Version ?? "—").Append('\n');
        sb.Append("- **Versión completa:** ").Append(VersionCompleta ?? "—").Append('\n');
        sb.Append("- **Versión de ensamblado:** ").Append(VersionEnsamblado ?? "—").Append('\n');
        sb.Append("- **Versión de archivo:** ").Append(VersionArchivo ?? "—").Append('\n');
        sb.Append("- **Framework:** ").Append(Framework ?? "—").Append('\n');
        sb.Append("- **Latino.Core requerido:** ").Append(CoreRequerido ?? "—").Append('\n');
        sb.Append("- **Compilación:** ").Append(Compilacion ?? "—").Append('\n');
        sb.Append("- **SHA-256:** `").Append(Sha256).Append("`\n");
        sb.Append("- **Funciones:** ").Append(Funciones.Count).Append('\n').Append('\n');

        sb.Append("## Funciones").Append('\n').Append('\n');
        if (Funciones.Count == 0)
        {
            sb.Append("El ensamblado no exporta funciones de plugin.").Append('\n');
            return sb.ToString();
        }

        sb.Append("| Función | Módulo | Argumentos | Retorno | Ayuda |\n");
        sb.Append("| --- | --- | --- | --- | --- |\n");
        foreach (var f in Funciones)
        {
            string nombre = "`" + EscaparCelda(f.Nombre) + "`";
            string modulo = f.Modulo is null ? "—" : "`" + EscaparCelda(f.Modulo) + "`";
            string argumentos = f.Argumentos is null ? "—" : "`" + EscaparCelda(f.Argumentos) + "`";
            string retorno = f.Retorno is null ? "no declarado" : "`" + EscaparCelda(f.Retorno) + "`";
            string ayuda = EscaparCelda(f.Ayuda);
            sb.Append("| ").Append(nombre)
              .Append(" | ").Append(modulo)
              .Append(" | ").Append(argumentos)
              .Append(" | ").Append(retorno)
              .Append(" | ").Append(ayuda)
              .Append(" |\n");
        }
        return sb.ToString();
    }

    private static readonly JsonSerializerOptions JsonOpciones = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private string ADocumentoJson()
    {
        var documento = new
        {
            nombre = Nombre,
            ensamblado = Ensamblado,
            version = Version,
            versionCompleta = VersionCompleta,
            versionEnsamblado = VersionEnsamblado,
            versionArchivo = VersionArchivo,
            commit = Commit,
            framework = Framework,
            coreRequerido = CoreRequerido,
            ruta = Ruta,
            tamano = Tamano,
            sha256 = Sha256,
            administrado = Administrado,
            esPlugin = EsPlugin,
            compilacion = Compilacion,
            funciones = Funciones.Select(f => new
            {
                nombre = f.Nombre,
                modulo = f.Modulo,
                argumentos = f.Argumentos,
                ayuda = f.Ayuda,
                retorno = f.Retorno
            }).ToList()
        };
        return JsonSerializer.Serialize(documento, JsonOpciones);
    }

    /// <summary>Formato "latdoc" (esquema 1) para un ensamblado .dll.</summary>
    public string ADocumentoLatDoc()
    {
        var simbolos = new List<LatSimbolo>(Funciones.Count);
        foreach (FuncionInfo f in Funciones)
        {
            simbolos.Add(new LatSimbolo
            {
                Nombre = f.Nombre,
                Clase = f.Modulo is not null ? "metodo" : "funcion",
                Contenedor = f.Modulo,
                Firma = f.Nombre + "(" + (f.Argumentos ?? "") + ")",
                Descripcion = f.Ayuda,
                Parametros = LatSourceInspector.ParsearArgumentos(f.Argumentos),
                Retorno = f.Retorno is null ? null : new LatRetorno(f.Retorno, null),
                Ejemplos = Array.Empty<string>(),
                Obsoleto = null,
                Privado = false,
                Linea = null
            });
        }
        return LatDocJson.Serializar("dll", Nombre, null, simbolos);
    }
}

/// <summary>Conversión de valores C# a LatinoObject compartida por el plugin.</summary>
internal static class InspectorValores
{
    public static LatinoObject CadenaONulo(string? valor) =>
        valor is null ? LatinoNull.Instance : new LatinoString(valor);

    public static LatinoDictionary Dic(params (string Clave, LatinoObject Valor)[] pares)
    {
        var dic = new Dictionary<LatinoObject, LatinoObject>(LatinoObjectComparer.Instance);
        foreach (var (clave, valor) in pares)
            dic[new LatinoString(clave)] = valor;
        return new LatinoDictionary(dic);
    }
}

/// <summary>
/// Lector estático de ensamblados: PEReader + MetadataReader sobre FileStream(FileShare.Read).
/// Nunca llama a Assembly.Load* sobre el archivo inspeccionado.
/// </summary>
internal static class PeMetadataInspector
{
    public const string NotaHeuristica =
        "Análisis heurístico basado en metadatos (TypeRef, MemberRef, ImplMap); no es un sandbox " +
        "ni garantiza que el plugin no realice otras operaciones en tiempo de ejecución.";

    private const string NombreLatinoExtension = "Latino.Core.Types.LatinoExtensionAttribute";
    private const string NombreLista = "System.Collections.Generic.List`1<Latino.Core.Types.LatinoObject>";
    private const string NombreInterpreter = "Latino.Core.Runtime.Interpreter";

    private static readonly HashSet<string> TiposArchivo = new(StringComparer.Ordinal)
    {
        "System.IO.File",
        "System.IO.Directory",
        "System.IO.FileStream",
        "System.IO.StreamReader",
        "System.IO.StreamWriter",
        "System.IO.FileInfo",
        "System.IO.DirectoryInfo",
        "System.IO.FileSystemWatcher"
    };

    public static string CalcularSha256(string ruta)
    {
        try
        {
            using var fs = new FileStream(ruta, FileMode.Open, FileAccess.Read, FileShare.Read);
            return Convert.ToHexStringLower(SHA256.HashData(fs));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new RuntimeError(null!, $"No se puede leer el archivo '{ruta}': {ex.Message}");
        }
    }

    public static Inspeccion Inspeccionar(string ruta)
    {
        string rutaCompleta;
        try
        {
            rutaCompleta = Path.GetFullPath(ruta);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new RuntimeError(null!, $"Ruta de archivo inválida: {ex.Message}");
        }

        if (!File.Exists(rutaCompleta))
            throw new RuntimeError(null!, $"No se encuentra el archivo: {rutaCompleta}");

        long tamano;
        try
        {
            tamano = new FileInfo(rutaCompleta).Length;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new RuntimeError(null!, $"No se puede leer el archivo '{rutaCompleta}': {ex.Message}");
        }

        string sha256 = CalcularSha256(rutaCompleta);
        var inspeccion = new Inspeccion
        {
            Ruta = rutaCompleta,
            Nombre = Path.GetFileNameWithoutExtension(rutaCompleta),
            Tamano = tamano,
            Sha256 = sha256
        };

        try
        {
            using var fs = new FileStream(rutaCompleta, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var pe = new PEReader(fs, PEStreamOptions.LeaveOpen);

            if (!pe.HasMetadata)
            {
                // PE nativo (biblioteca del sistema, ejecutable no administrado): no es error.
                inspeccion.Administrado = false;
                return inspeccion;
            }

            MetadataReader reader = pe.GetMetadataReader();
            inspeccion.Administrado = true;
            LeerMetadatos(reader, inspeccion);
            return inspeccion;
        }
        catch (BadImageFormatException ex)
        {
            throw new RuntimeError(null!, $"El archivo no es un binario PE válido: {rutaCompleta} ({ex.Message})");
        }
        catch (InvalidOperationException ex)
        {
            throw new RuntimeError(null!, $"El archivo no es un binario PE válido: {rutaCompleta} ({ex.Message})");
        }
        catch (IOException ex)
        {
            throw new RuntimeError(null!, $"No se puede leer el archivo '{rutaCompleta}': {ex.Message}");
        }
    }

    private static void LeerMetadatos(MetadataReader reader, Inspeccion inspeccion)
    {
        if (reader.IsAssembly)
        {
            AssemblyDefinition asm = reader.GetAssemblyDefinition();
            inspeccion.Ensamblado = reader.GetString(asm.Name);
            inspeccion.VersionEnsamblado = asm.Version.ToString();
            LeerAtributosEnsamblado(reader, asm, inspeccion);
            if (string.IsNullOrEmpty(inspeccion.Version))
                inspeccion.Version = NormalizarVersion(asm.Version);
        }

        LeerReferencias(reader, inspeccion);
        LeerFunciones(reader, inspeccion);
        LeerCapacidades(reader, inspeccion.Capacidades);
    }

    private static void LeerAtributosEnsamblado(MetadataReader reader, AssemblyDefinition asm, Inspeccion inspeccion)
    {
        foreach (CustomAttributeHandle handle in asm.GetCustomAttributes())
        {
            CustomAttribute ca = reader.GetCustomAttribute(handle);
            string tipo = NombreTipoAtributo(reader, ca.Constructor);
            switch (tipo)
            {
                case "System.Reflection.AssemblyInformationalVersionAttribute":
                {
                    var valor = Decodificar(reader, ca);
                    if (valor.FixedArguments.Length > 0 && valor.FixedArguments[0].Value is string info && info.Length > 0)
                        inspeccion.VersionCompleta = info;
                    break;
                }
                case "System.Reflection.AssemblyFileVersionAttribute":
                {
                    var valor = Decodificar(reader, ca);
                    if (valor.FixedArguments.Length > 0 && valor.FixedArguments[0].Value is string archivo && archivo.Length > 0)
                        inspeccion.VersionArchivo = archivo;
                    break;
                }
                case "System.Runtime.Versioning.TargetFrameworkAttribute":
                {
                    var valor = Decodificar(reader, ca);
                    if (valor.FixedArguments.Length > 0 && valor.FixedArguments[0].Value is string framework && framework.Length > 0)
                        inspeccion.Framework = framework;
                    break;
                }
                case "System.Diagnostics.DebuggableAttribute":
                {
                    var valor = Decodificar(reader, ca);
                    inspeccion.Compilacion = InterpretarDebuggable(valor);
                    break;
                }
            }
        }

        if (!string.IsNullOrEmpty(inspeccion.VersionCompleta))
        {
            string completa = inspeccion.VersionCompleta;
            int mas = completa.IndexOf('+');
            if (mas >= 0)
            {
                inspeccion.Version = completa[..mas];
                string commit = completa[(mas + 1)..];
                inspeccion.Commit = commit.Length > 0 ? commit : null;
            }
            else
            {
                inspeccion.Version = completa;
            }
        }
    }

    private static string? InterpretarDebuggable(CustomAttributeValue<string> valor)
    {
        var args = valor.FixedArguments;
        if (args.Length >= 2 && args[0].Value is bool && args[1].Value is bool optimizacionDeshabilitada)
            return optimizacionDeshabilitada ? "Debug" : "Release";
        if (args.Length == 1)
        {
            if (args[0].Value is int modos)
                return (modos & 0x100) != 0 ? "Debug" : "Release";
            if (args[0].Value is bool activo)
                return activo ? "Debug" : "Release";
        }
        return null;
    }

    private static void LeerReferencias(MetadataReader reader, Inspeccion inspeccion)
    {
        Version? versionCore = null;
        var referencias = new List<ReferenciaInfo>();
        foreach (AssemblyReferenceHandle handle in reader.AssemblyReferences)
        {
            AssemblyReference referencia = reader.GetAssemblyReference(handle);
            string nombre = reader.GetString(referencia.Name);
            referencias.Add(new ReferenciaInfo(nombre, referencia.Version.ToString(), ClasificarReferencia(nombre)));
            if (string.Equals(nombre, "Latino.Core", StringComparison.Ordinal))
                versionCore = referencia.Version;
        }
        referencias.Sort((a, b) => string.CompareOrdinal(a.Nombre, b.Nombre));
        inspeccion.Referencias.AddRange(referencias);
        inspeccion.CoreRequerido = versionCore is null ? null : NormalizarVersion(versionCore);
    }

    private static string ClasificarReferencia(string nombre)
    {
        if (string.Equals(nombre, "Latino.Core", StringComparison.Ordinal) ||
            nombre.StartsWith("Latino.", StringComparison.Ordinal))
            return "latino";
        if (BclCatalog.EsBcl(nombre))
            return "bcl";
        return "tercero";
    }

    private static void LeerFunciones(MetadataReader reader, Inspeccion inspeccion)
    {
        // Diccionario para deduplicar por nombre (PluginLoader sobrescribe: gana la última).
        var porNombre = new Dictionary<string, FuncionInfo>(StringComparer.Ordinal);

        foreach (TypeDefinitionHandle typeHandle in reader.TypeDefinitions)
        {
            TypeDefinition tipo = reader.GetTypeDefinition(typeHandle);
            if (tipo.GetGenericParameters().Count > 0) continue;

            foreach (MethodDefinitionHandle methodHandle in tipo.GetMethods())
            {
                MethodDefinition metodo = reader.GetMethodDefinition(methodHandle);
                MethodAttributes attrs = metodo.Attributes;
                if ((attrs & MethodAttributes.MemberAccessMask) != MethodAttributes.Public) continue;
                if ((attrs & MethodAttributes.Static) == 0) continue;
                if (metodo.GetGenericParameters().Count > 0) continue;

                CustomAttribute? atributo = null;
                foreach (CustomAttributeHandle caHandle in metodo.GetCustomAttributes())
                {
                    CustomAttribute ca = reader.GetCustomAttribute(caHandle);
                    if (NombreTipoAtributo(reader, ca.Constructor) == NombreLatinoExtension)
                    {
                        atributo = ca;
                        break;
                    }
                }
                if (atributo is null) continue;

                MethodSignature<string> firma = metodo.DecodeSignature(SignatureTypeProvider.Instance, null);
                if (!FirmaValida(firma)) continue;

                CustomAttributeValue<string> valor = Decodificar(reader, atributo.Value);
                string? nombre = valor.FixedArguments.Length > 0 ? valor.FixedArguments[0].Value as string : null;
                if (string.IsNullOrEmpty(nombre)) continue;

                string? ayuda = null, argumentos = null, retorno = null;
                foreach (var nombrado in valor.NamedArguments)
                {
                    switch (nombrado.Name)
                    {
                        case "Help": ayuda = nombrado.Value as string; break;
                        case "Args": argumentos = nombrado.Value as string; break;
                        case "Returns": retorno = nombrado.Value as string; break;
                    }
                }

                // Dato ausente o vacío -> nulo (nunca cadena vacía). Un Returns = "nulo" explícito se conserva.
                ayuda = string.IsNullOrEmpty(ayuda) ? null : ayuda;
                argumentos = string.IsNullOrEmpty(argumentos) ? null : argumentos;
                retorno = string.IsNullOrEmpty(retorno) ? null : retorno;

                int punto = nombre.IndexOf('.');
                string? modulo = punto > 0 ? nombre[..punto] : null;
                porNombre[nombre] = new FuncionInfo(nombre, modulo, argumentos, ayuda, retorno);
            }
        }

        inspeccion.Funciones.AddRange(porNombre.Values);
        inspeccion.Funciones.Sort((a, b) => string.CompareOrdinal(a.Nombre, b.Nombre));
    }

    private static bool FirmaValida(MethodSignature<string> firma)
    {
        if (firma.Header.IsInstance || firma.GenericParameterCount != 0) return false;
        ImmutableArray<string> parametros = firma.ParameterTypes;
        if (parametros.Length == 1)
            return parametros[0] == NombreLista;
        if (parametros.Length == 2)
            return parametros[0] == NombreInterpreter && parametros[1] == NombreLista;
        return false;
    }

    private static void LeerCapacidades(MetadataReader reader, CapacidadesInfo capacidades)
    {
        foreach (TypeReferenceHandle handle in reader.TypeReferences)
        {
            string nombre = SignatureTypeProvider.NombreReferencia(reader, handle);
            ClasificarTipo(capacidades, nombre);
        }

        foreach (MemberReferenceHandle handle in reader.MemberReferences)
        {
            MemberReference mr = reader.GetMemberReference(handle);
            string? tipoPadre = NombreTipoDesdeHandle(reader, mr.Parent);
            if (string.IsNullOrEmpty(tipoPadre)) continue;
            string miembro = reader.GetString(mr.Name);

            ClasificarTipo(capacidades, tipoPadre);

            if (tipoPadre == "System.Reflection.Assembly" && miembro.StartsWith("Load", StringComparison.Ordinal))
                capacidades.Agregar("cargaDinamica", $"{tipoPadre}.{miembro}");
            else if (tipoPadre == "System.Activator" && miembro == "CreateInstance")
                capacidades.Agregar("cargaDinamica", $"{tipoPadre}.{miembro}");
            else if (tipoPadre == "System.Type" && miembro == "GetType")
                capacidades.Agregar("cargaDinamica", $"{tipoPadre}.{miembro}");
            else if (tipoPadre.StartsWith("System.Runtime.Loader.AssemblyLoadContext", StringComparison.Ordinal))
                capacidades.Agregar("cargaDinamica", $"{tipoPadre}.{miembro}");
            else if (tipoPadre == "System.Runtime.InteropServices.Marshal" ||
                     tipoPadre.StartsWith("System.Runtime.InteropServices.NativeLibrary", StringComparison.Ordinal))
                capacidades.Agregar("nativo", $"{tipoPadre}.{miembro}");
        }

        // P/Invoke: filas ImplMap (MethodAttributes.PinvokeImpl + MethodImport -> ModuleRef).
        foreach (TypeDefinitionHandle typeHandle in reader.TypeDefinitions)
        {
            TypeDefinition tipo = reader.GetTypeDefinition(typeHandle);
            foreach (MethodDefinitionHandle methodHandle in tipo.GetMethods())
            {
                MethodDefinition metodo = reader.GetMethodDefinition(methodHandle);
                if ((metodo.Attributes & MethodAttributes.PinvokeImpl) == 0) continue;
                MethodImport import = metodo.GetImport();
                if (import.Name.IsNil) continue;
                string entrada = reader.GetString(import.Name);
                string modulo = import.Module.IsNil
                    ? ""
                    : reader.GetString(reader.GetModuleReference(import.Module).Name);
                string indicio = modulo.Length > 0 ? $"{modulo}!{entrada}" : entrada;
                capacidades.Agregar("nativo", indicio);
            }
        }
    }

    private static void ClasificarTipo(CapacidadesInfo capacidades, string nombre)
    {
        if (nombre.StartsWith("System.Net.", StringComparison.Ordinal))
            capacidades.Agregar("red", nombre);

        if (nombre is "System.Diagnostics.Process" or "System.Diagnostics.ProcessStartInfo")
            capacidades.Agregar("procesos", nombre);

        if (TiposArchivo.Contains(nombre))
            capacidades.Agregar("archivos", nombre);

        if (nombre == "System.Environment" || nombre.StartsWith("Microsoft.Win32.Registry", StringComparison.Ordinal))
            capacidades.Agregar("entorno", nombre);

        if (nombre.StartsWith("System.Reflection.Emit.", StringComparison.Ordinal) ||
            nombre.StartsWith("System.Runtime.Loader.AssemblyLoadContext", StringComparison.Ordinal))
            capacidades.Agregar("cargaDinamica", nombre);

        if (nombre == "System.Runtime.InteropServices.Marshal" ||
            nombre.StartsWith("System.Runtime.InteropServices.NativeLibrary", StringComparison.Ordinal))
            capacidades.Agregar("nativo", nombre);
    }

    internal static string? NombreTipoDesdeHandle(MetadataReader reader, EntityHandle handle)
    {
        return handle.Kind switch
        {
            HandleKind.TypeReference => SignatureTypeProvider.NombreReferencia(reader, (TypeReferenceHandle)handle),
            HandleKind.TypeDefinition => SignatureTypeProvider.NombreDefinicion(reader, (TypeDefinitionHandle)handle),
            HandleKind.TypeSpecification => reader.GetTypeSpecification((TypeSpecificationHandle)handle)
                .DecodeSignature(SignatureTypeProvider.Instance, null),
            _ => null
        };
    }

    internal static string NombreTipoAtributo(MetadataReader reader, EntityHandle constructor)
    {
        if (constructor.Kind == HandleKind.MemberReference)
        {
            MemberReference mr = reader.GetMemberReference((MemberReferenceHandle)constructor);
            return NombreTipoDesdeHandle(reader, mr.Parent) ?? "";
        }
        if (constructor.Kind == HandleKind.MethodDefinition)
        {
            MethodDefinition md = reader.GetMethodDefinition((MethodDefinitionHandle)constructor);
            return SignatureTypeProvider.NombreDefinicion(reader, md.GetDeclaringType());
        }
        return "";
    }

    private static CustomAttributeValue<string> Decodificar(MetadataReader reader, CustomAttribute ca) =>
        ca.DecodeValue(CustomAttributeTypeProvider.Instance);

    internal static string NormalizarVersion(Version? version)
    {
        if (version is null) return "";
        if (version.Build < 0) return $"{version.Major}.{version.Minor}";
        if (version.Revision > 0) return $"{version.Major}.{version.Minor}.{version.Build}.{version.Revision}";
        return $"{version.Major}.{version.Minor}.{version.Build}";
    }
}

/// <summary>Catálogo de ensamblados del targeting pack Microsoft.NETCore.App incrustado al compilar.</summary>
internal static class BclCatalog
{
    private static readonly Lazy<HashSet<string>> Nombres = new(Cargar, LazyThreadSafetyMode.ExecutionAndPublication);

    private static HashSet<string> Cargar()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using Stream? stream = typeof(BclCatalog).Assembly
            .GetManifestResourceStream("Latino.Inspector.bcl_assemblies.txt");
        if (stream is null) return set;
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        string? linea;
        while ((linea = reader.ReadLine()) is not null)
        {
            string nombre = linea.Trim();
            if (nombre.Length > 0) set.Add(nombre);
        }
        return set;
    }

    public static bool EsBcl(string nombre) =>
        nombre is "mscorlib" or "netstandard" || Nombres.Value.Contains(nombre);
}

/// <summary>Decodifica firmas de métodos a nombres completos sin cargar tipos.</summary>
internal sealed class SignatureTypeProvider : ISignatureTypeProvider<string, object?>
{
    public static readonly SignatureTypeProvider Instance = new();

    public static string Primitivo(PrimitiveTypeCode typeCode) => typeCode switch
    {
        PrimitiveTypeCode.Boolean => "System.Boolean",
        PrimitiveTypeCode.Char => "System.Char",
        PrimitiveTypeCode.SByte => "System.SByte",
        PrimitiveTypeCode.Byte => "System.Byte",
        PrimitiveTypeCode.Int16 => "System.Int16",
        PrimitiveTypeCode.UInt16 => "System.UInt16",
        PrimitiveTypeCode.Int32 => "System.Int32",
        PrimitiveTypeCode.UInt32 => "System.UInt32",
        PrimitiveTypeCode.Int64 => "System.Int64",
        PrimitiveTypeCode.UInt64 => "System.UInt64",
        PrimitiveTypeCode.Single => "System.Single",
        PrimitiveTypeCode.Double => "System.Double",
        PrimitiveTypeCode.String => "System.String",
        PrimitiveTypeCode.IntPtr => "System.IntPtr",
        PrimitiveTypeCode.UIntPtr => "System.UIntPtr",
        PrimitiveTypeCode.Object => "System.Object",
        PrimitiveTypeCode.Void => "System.Void",
        PrimitiveTypeCode.TypedReference => "System.TypedReference",
        _ => typeCode.ToString()
    };

    public static string NombreDefinicion(MetadataReader reader, TypeDefinitionHandle handle)
    {
        TypeDefinition td = reader.GetTypeDefinition(handle);
        string nombre = reader.GetString(td.Name);
        TypeDefinitionHandle declarante = td.GetDeclaringType();
        if (!declarante.IsNil)
            return NombreDefinicion(reader, declarante) + "+" + nombre;
        string ns = reader.GetString(td.Namespace);
        return string.IsNullOrEmpty(ns) ? nombre : ns + "." + nombre;
    }

    public static string NombreReferencia(MetadataReader reader, TypeReferenceHandle handle)
    {
        TypeReference tr = reader.GetTypeReference(handle);
        string nombre = reader.GetString(tr.Name);
        if (tr.ResolutionScope.Kind == HandleKind.TypeReference)
            return NombreReferencia(reader, (TypeReferenceHandle)tr.ResolutionScope) + "+" + nombre;
        string ns = reader.GetString(tr.Namespace);
        return string.IsNullOrEmpty(ns) ? nombre : ns + "." + nombre;
    }

    public string GetPrimitiveType(PrimitiveTypeCode typeCode) => Primitivo(typeCode);

    public string GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind) =>
        NombreDefinicion(reader, handle);

    public string GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind) =>
        NombreReferencia(reader, handle);

    public string GetTypeFromSpecification(MetadataReader reader, object? genericContext, TypeSpecificationHandle handle, byte rawTypeKind) =>
        reader.GetTypeSpecification(handle).DecodeSignature(this, genericContext);

    public string GetSZArrayType(string elementType) => elementType + "[]";

    public string GetArrayType(string elementType, ArrayShape shape) =>
        elementType + "[" + new string(',', Math.Max(0, shape.Rank - 1)) + "]";

    public string GetByReferenceType(string elementType) => elementType + "&";

    public string GetPointerType(string elementType) => elementType + "*";

    public string GetGenericInstantiation(string genericType, ImmutableArray<string> typeArguments) =>
        genericType + "<" + string.Join(", ", typeArguments) + ">";

    public string GetGenericMethodParameter(object? genericContext, int index) => "!!" + index;

    public string GetGenericTypeParameter(object? genericContext, int index) => "!" + index;

    public string GetFunctionPointerType(MethodSignature<string> signature) => "delegate*";

    public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) => unmodifiedType;

    public string GetPinnedType(string elementType) => elementType;
}

/// <summary>Proveedor de tipos para decodificar blobs de CustomAttribute sin cargar tipos.</summary>
internal sealed class CustomAttributeTypeProvider : ICustomAttributeTypeProvider<string>
{
    public static readonly CustomAttributeTypeProvider Instance = new();

    public string GetPrimitiveType(PrimitiveTypeCode typeCode) => SignatureTypeProvider.Primitivo(typeCode);

    public string GetSystemType() => "System.Type";

    public bool IsSystemType(string type) => type is "System.Type" or "System.RuntimeType";

    public string GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind) =>
        SignatureTypeProvider.NombreDefinicion(reader, handle);

    public string GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind) =>
        SignatureTypeProvider.NombreReferencia(reader, handle);

    public string GetTypeFromSpecification(MetadataReader reader, object? genericContext, TypeSpecificationHandle handle, byte rawTypeKind) =>
        reader.GetTypeSpecification(handle).DecodeSignature(SignatureTypeProvider.Instance, genericContext);

    public string GetSZArrayType(string elementType) => elementType + "[]";

    public string GetTypeFromSerializedName(string name)
    {
        if (string.IsNullOrEmpty(name)) return name;
        string limpio = name.Trim();
        int corchete = limpio.IndexOf(']');
        if (limpio.StartsWith('[') && corchete > 0) limpio = limpio[(corchete + 1)..].Trim();
        int coma = limpio.IndexOf(',');
        if (coma > 0) limpio = limpio[..coma].Trim();
        return limpio;
    }

    public PrimitiveTypeCode GetUnderlyingEnumType(string type) => PrimitiveTypeCode.Int32;
}
