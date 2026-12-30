using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Latino.Core.Analysis;
using Latino.Core.Runtime;
using Latino.Core.Types;

namespace Latino.Inspector;

/// <summary>Parámetro de un símbolo .lat tal como lo expone el esquema latdoc.</summary>
internal sealed record LatParametro(string Nombre, string? PorDefecto, string? Tipo, string? Descripcion);

/// <summary>Retorno documentado con @retorna/@retorno.</summary>
internal sealed record LatRetorno(string? Tipo, string? Descripcion);

/// <summary>Símbolo exportado en el esquema latdoc (esquema: 1).</summary>
internal sealed class LatSimbolo
{
    public required string Nombre { get; init; }
    public required string Clase { get; init; }
    public string? Contenedor { get; init; }
    public required string Firma { get; init; }
    public string? Descripcion { get; init; }
    public IReadOnlyList<LatParametro> Parametros { get; init; } = Array.Empty<LatParametro>();
    public LatRetorno? Retorno { get; init; }
    public IReadOnlyList<string> Ejemplos { get; init; } = Array.Empty<string>();
    public string? Obsoleto { get; init; }
    public bool Privado { get; init; }
    public int? Linea { get; init; }
}

/// <summary>Documento latdoc de un módulo .lat o de un ensamblado .dll.</summary>
internal sealed class LatDocumento
{
    public string Nombre { get; init; } = "";
    public string? Resumen { get; init; }
    public bool AdvertenciaModulo { get; init; }
    public List<LatSimbolo> Simbolos { get; init; } = new();
}

/// <summary>Serialización JSON determinista del esquema "latdoc" (esquema: 1, UTF-8 sin BOM).</summary>
internal static class LatDocJson
{
    private static readonly JsonSerializerOptions Opciones = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static string Serializar(string tipo, string nombre, string? resumen, IEnumerable<LatSimbolo> simbolos)
    {
        var dto = new DocumentoDto
        {
            Esquema = 1,
            Tipo = tipo,
            Nombre = nombre,
            Resumen = resumen,
            Simbolos = simbolos.Select(s => new SimboloDto
            {
                Nombre = s.Nombre,
                Clase = s.Clase,
                Contenedor = s.Contenedor,
                Firma = s.Firma,
                Descripcion = s.Descripcion,
                Parametros = s.Parametros.Select(p => new ParametroDto
                {
                    Nombre = p.Nombre,
                    PorDefecto = p.PorDefecto,
                    Tipo = p.Tipo,
                    Descripcion = p.Descripcion
                }).ToList(),
                Retorno = s.Retorno is null ? null : new RetornoDto
                {
                    Tipo = s.Retorno.Tipo,
                    Descripcion = s.Retorno.Descripcion
                },
                Ejemplos = s.Ejemplos.ToList(),
                Obsoleto = s.Obsoleto,
                Privado = s.Privado,
                Linea = s.Linea
            }).ToList()
        };
        return JsonSerializer.Serialize(dto, Opciones);
    }

    private sealed class DocumentoDto
    {
        [JsonPropertyName("esquema")] public int Esquema { get; set; }
        [JsonPropertyName("tipo")] public string Tipo { get; set; } = "lat";
        [JsonPropertyName("nombre")] public string Nombre { get; set; } = "";
        [JsonPropertyName("resumen")] public string? Resumen { get; set; }
        [JsonPropertyName("simbolos")] public List<SimboloDto> Simbolos { get; set; } = new();
    }

    private sealed class SimboloDto
    {
        [JsonPropertyName("nombre")] public string Nombre { get; set; } = "";
        [JsonPropertyName("clase")] public string Clase { get; set; } = "";
        [JsonPropertyName("contenedor")] public string? Contenedor { get; set; }
        [JsonPropertyName("firma")] public string Firma { get; set; } = "";
        [JsonPropertyName("descripcion")] public string? Descripcion { get; set; }
        [JsonPropertyName("parametros")] public List<ParametroDto> Parametros { get; set; } = new();
        [JsonPropertyName("retorno")] public RetornoDto? Retorno { get; set; }
        [JsonPropertyName("ejemplos")] public List<string> Ejemplos { get; set; } = new();
        [JsonPropertyName("obsoleto")] public string? Obsoleto { get; set; }
        [JsonPropertyName("privado")] public bool Privado { get; set; }
        [JsonPropertyName("linea")] public int? Linea { get; set; }
    }

    private sealed class ParametroDto
    {
        [JsonPropertyName("nombre")] public string Nombre { get; set; } = "";
        [JsonPropertyName("porDefecto")] public string? PorDefecto { get; set; }
        [JsonPropertyName("tipo")] public string? Tipo { get; set; }
        [JsonPropertyName("descripcion")] public string? Descripcion { get; set; }
    }

    private sealed class RetornoDto
    {
        [JsonPropertyName("tipo")] public string? Tipo { get; set; }
        [JsonPropertyName("descripcion")] public string? Descripcion { get; set; }
    }
}

/// <summary>
/// Analizador puro de módulos .lat: escáner léxico de una pasada (cadenas, comentarios
/// de línea y de bloque, doc-comments ##), extracción de símbolos y exportación latdoc.
/// Nunca ejecuta el script ni depende de Latino.Core para analizarlo (solo reutiliza
/// <see cref="Lexer.Keywords"/> como lista de palabras reservadas).
/// </summary>
internal static class LatSourceInspector
{
    private const string Identificador = @"[\p{L}_][\p{L}\p{N}_]*";
    private const string OperadorAsignacion = @"(?:=(?![=>])|\?\?=|\+=|-=|\*=|/=|%=|\.\.=)";

    private static readonly HashSet<string> PalabrasReservadas =
        new(Lexer.Keywords.Keys, StringComparer.Ordinal);

    private static readonly Regex ReFuncionNombrada = new(
        @"^\s*(?:funcion|fun)\s+(" + Identificador + @")\s*\(([^)]*)\)", RegexOptions.CultureInvariant);

    private static readonly Regex ReClase = new(
        @"^\s*clase\s+(" + Identificador + @")(?:\s+es\s+(" + Identificador + @"))?", RegexOptions.CultureInvariant);

    private static readonly Regex ReConstructor = new(
        @"^\s*constructor\s*\(([^)]*)\)", RegexOptions.CultureInvariant);

    private static readonly Regex RePropiedad = new(
        @"^\s*(?:mi|este|esta)\s*\.\s*(" + Identificador + @")(?:\s*" + OperadorAsignacion + @"([\s\S]*))?$",
        RegexOptions.CultureInvariant);

    private static readonly Regex ReLocalGlobal = new(
        @"^\s*(local|global)\s+(" + Identificador + @")(?:\s*" + OperadorAsignacion + @"([\s\S]*))?$",
        RegexOptions.CultureInvariant);

    private static readonly Regex ReAsignacion = new(
        @"^\s*(" + Identificador + @")\s*(" + OperadorAsignacion + @")([\s\S]*)$", RegexOptions.CultureInvariant);

    private static readonly Regex ReIntercambio = new(
        @"^\s*(" + Identificador + @")\s*~\s*(" + Identificador + @")\s*$", RegexOptions.CultureInvariant);

    private static readonly Regex ReIncremento = new(
        @"^\s*(?:(?:\+\+|--)(" + Identificador + @")|(" + Identificador + @")(?:\+\+|--))\s*$",
        RegexOptions.CultureInvariant);

    private static readonly Regex ReAsignacionDiccionario = new(
        @"^\s*(" + Identificador + @")\s*=\s*\{", RegexOptions.CultureInvariant);

    private static readonly Regex ReRetornarDiccionario = new(
        @"^\s*retornar\s*\{", RegexOptions.CultureInvariant);

    private static readonly Regex ReRhsAnonimo = new(
        @"^\s*(?:funcion|fun)\s*\(([^)]*)\)", RegexOptions.CultureInvariant);

    private static readonly Regex RePrimerToken = new(
        @"^\s*(" + Identificador + @")", RegexOptions.CultureInvariant);

    private static readonly Regex ReClaveDiccionario = new(
        @"([""'])((?:\\.|(?!\1)[^\\])*?)\1\s*:", RegexOptions.CultureInvariant);

    private static readonly Regex ReEscape = new(@"\\(.)", RegexOptions.CultureInvariant);

    private static readonly Regex ReInicioFuncionAnonima = new(
        @"^(?:funcion|fun)(?=[\s(])", RegexOptions.CultureInvariant);

    private static readonly Regex ReDocMarker = new(
        @"^[ \t]*##(?=[ \t]|$)(.*)$", RegexOptions.CultureInvariant);

    private static readonly Regex ReEtiquetaDoc = new(
        @"^@(param|retorna|retorno|tipo|ejemplo|obsoleto|privado|modulo)(?=\s|$)(.*)$",
        RegexOptions.CultureInvariant);

    private static readonly Regex ReInicioModulo = new(@"^@modulo(?=\s|$)", RegexOptions.CultureInvariant);

    private static readonly Regex ReNombreParametro = new(
        @"^([\p{L}_][\p{L}\p{N}_]*)\s*(.*)$", RegexOptions.CultureInvariant);

    private static readonly Regex ReTipoEntreLlaves = new(
        @"^\{([^}]*)\}\s*(.*)$", RegexOptions.CultureInvariant);

    private static readonly Regex ReSeparadorParrafo = new(
        @"\r?\n\s*\r?\n", RegexOptions.CultureInvariant);

    private static readonly Regex ReNumerico = new(
        @"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    private static readonly Regex ReBooleano = new(
        @"^(?:cierto|verdadero|falso|espurio)$", RegexOptions.CultureInvariant);

    private static readonly Regex ReMatriz = new(@"^\[\s*\[", RegexOptions.CultureInvariant);
    private static readonly Regex ReTuplaCrear = new(@"^tupla\.crear\s*\(", RegexOptions.CultureInvariant);
    private static readonly Regex ReRhsFuncion = new(@"^(?:funcion|fun)\s*\(", RegexOptions.CultureInvariant);
    private static readonly Regex ReInstanciaExplicita = new(
        @"^(?:crear|nueva|nuevo)\s+(" + Identificador + @")\s*\(?", RegexOptions.CultureInvariant);
    private static readonly Regex ReCastTexto = new(
        @"^(?:acadena|tipo|ç|pedir|leer)\s*\(", RegexOptions.CultureInvariant);
    private static readonly Regex ReAnumero = new(@"^anumero\s*\(", RegexOptions.CultureInvariant);
    private static readonly Regex ReAlogico = new(@"^alogico\s*\(", RegexOptions.CultureInvariant);
    private static readonly Regex ReRango = new(@"^rango\s*\(", RegexOptions.CultureInvariant);
    private static readonly Regex RePalabraRet = new(@"\bret\b", RegexOptions.CultureInvariant);
    private static readonly Regex RePalabraFin = new(@"\bfin\b", RegexOptions.CultureInvariant);

    private static readonly HashSet<string> AperturasDeBloque = new(StringComparer.Ordinal)
    {
        "si", "mientras", "para", "desde", "funcion", "fun", "clase",
        "constructor", "elegir", "intentar", "repetir"
    };

    private static readonly HashSet<string> IntermediasDeBloque = new(StringComparer.Ordinal)
    {
        "sino", "osi", "atrapar", "caso", "otro", "defecto"
    };

    #region API pública

    /// <summary>Lee y analiza un archivo .lat sin ejecutarlo.</summary>
    public static LatDocumento Inspeccionar(string ruta)
    {
        string texto;
        try
        {
            texto = File.ReadAllText(ruta, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new RuntimeError(null!, $"No se puede leer el archivo '{ruta}': {ex.Message}");
        }
        return Analizar(texto, Path.GetFileNameWithoutExtension(ruta));
    }

    /// <summary>Analiza el texto fuente de un módulo .lat (puro, sin E/S).</summary>
    public static LatDocumento Analizar(string texto, string nombreModulo)
    {
        string original = Normalizar(texto);
        Vista vista = Preprocesar(original);
        List<Sentencia> sentencias = DividirSentencias(vista);
        var rastreador = new RastreadorBloques(vista.Enmascarado);
        var (componentes, resumenModulo, advertenciaModulo) = ExtraerDocComments(original, vista.EnmascaradoDoc);

        var ledger = new Dictionary<int, DocBloque>();
        string[] lineasCrudas = original.Split('\n');
        foreach (DocBloque componente in componentes)
        {
            if (componente.ModuloCandidato) continue;
            int objetivo = componente.EndLine + 1;
            if (objetivo > lineasCrudas.Length) continue;
            string cruda = QuitarCrFinal(lineasCrudas[objetivo - 1]);
            if (cruda.Trim().Length == 0) continue;
            ledger[objetivo] = componente;
        }

        var simbolos = new List<SimboloInterno>();
        var porClave = new Dictionary<string, SimboloInterno>(StringComparer.Ordinal);
        var nombresRaiz = new HashSet<string>(StringComparer.Ordinal);
        Scope raiz = rastreador.Raiz;

        void Registrar(SimboloInterno borrador) =>
            RegistrarSimbolo(borrador, simbolos, porClave, nombresRaiz, raiz);

        foreach (Sentencia st in sentencias)
        {
            if (st.Enmascarado.Trim().Length == 0) continue;
            string? primero = PrimerToken(st.Enmascarado);
            if (primero is "fin" or "hasta") continue;
            if (primero is "ret" or "si" or "sino" or "mientras" or "romper" or "continuar"
                or "imprimir" or "escribir" or "mostrar") continue;

            int linea = st.Linea;
            List<Scope> scopes = rastreador.EnclosingScopes(linea);
            DocBloque? doc = ledger.TryGetValue(linea, out DocBloque? componenteLinea) ? componenteLinea : null;

            if (primero == "clase")
            {
                Match m = ReClase.Match(st.Enmascarado);
                if (m.Success)
                {
                    string? nombre = SliceDe(st.Original, m.Groups[1]);
                    if (!string.IsNullOrEmpty(nombre) && !EsReservada(nombre))
                    {
                        Registrar(new SimboloInterno
                        {
                            Nombre = nombre!,
                            Kind = KindSimbolo.Clase,
                            Scope = raiz,
                            Linea = linea,
                            Doc = doc
                        });
                    }
                    continue;
                }
            }

            if (primero is "funcion" or "fun")
            {
                Match m = ReFuncionNombrada.Match(st.Enmascarado);
                if (m.Success)
                {
                    string? nombre = SliceDe(st.Original, m.Groups[1]);
                    string? paramsRaw = SliceDe(st.SinComentarios, m.Groups[2]);
                    if (!string.IsNullOrEmpty(nombre) && !EsReservada(nombre))
                    {
                        string? ownerClass = ClaseActual(scopes);
                        Scope scopeFuncion = rastreador.BuscarScopeFuncion(linea, nombre!)
                            ?? NuevoScope(ClaseScope.Funcion, nombre, linea, linea);
                        var (parametros, detallesCrudos) = ParsearParametrosYDetalles(paramsRaw);
                        List<LatParametro> paramsDetail = ConstruirDetalleParametros(paramsRaw, parametros, doc, detallesCrudos);
                        Registrar(new SimboloInterno
                        {
                            Nombre = nombre!,
                            Kind = ownerClass is null ? KindSimbolo.Funcion : KindSimbolo.Metodo,
                            Scope = scopeFuncion,
                            Linea = linea,
                            OwnerClass = ownerClass,
                            ParamsDetail = paramsDetail,
                            Doc = doc
                        });
                    }
                    continue;
                }
            }

            if (primero == "constructor")
            {
                Match m = ReConstructor.Match(st.Enmascarado);
                if (m.Success)
                {
                    string? ownerClass = ClaseActual(scopes);
                    string? paramsRaw = SliceDe(st.SinComentarios, m.Groups[1]);
                    List<string> parametros = ParsearParametros(paramsRaw);
                    List<LatParametro> paramsDetail = ConstruirDetalleParametros(paramsRaw, parametros, doc);
                    if (ownerClass is not null)
                    {
                        SimboloInterno? clase = simbolos.FirstOrDefault(s => s.Kind == KindSimbolo.Clase && s.Nombre == ownerClass);
                        if (clase is not null)
                        {
                            clase.ParamsDetail = paramsDetail;
                            // El bloque del constructor describe a sus parámetros; solo sustituye
                            // la documentación de la clase si esta no tenía doc propia.
                            if (doc is not null && clase.Doc is null)
                            {
                                clase.Doc = doc;
                                clase.Obsoleto = doc.Obsoleto;
                                clase.Privado = doc.Privado;
                            }
                        }
                    }
                    continue;
                }
            }

            if (primero is "mi" or "este" or "esta")
            {
                Match m = RePropiedad.Match(st.Enmascarado);
                if (m.Success)
                {
                    string? nombre = SliceDe(st.Original, m.Groups[1]);
                    string? ownerClass = ClaseActual(scopes);
                    if (!string.IsNullOrEmpty(nombre) && !EsReservada(nombre))
                    {
                        Scope scope = scopes.FirstOrDefault(s => s.Kind == ClaseScope.Clase) ?? raiz;
                        Registrar(new SimboloInterno
                        {
                            Nombre = nombre!,
                            Kind = KindSimbolo.Propiedad,
                            Scope = scope,
                            Linea = linea,
                            OwnerClass = ownerClass,
                            Doc = doc
                        });
                    }
                    continue;
                }
            }

            if (primero is "para" or "desde" or "atrapar") continue;

            if (primero is "local" or "global")
            {
                Match m = ReLocalGlobal.Match(st.Enmascarado);
                if (m.Success)
                {
                    string? calificador = SliceDe(st.Enmascarado, m.Groups[1]);
                    string? nombre = SliceDe(st.Original, m.Groups[2]);
                    if (!string.IsNullOrEmpty(nombre) && !EsReservada(nombre))
                    {
                        Scope scope = calificador == "global" ? raiz : scopes[^1];
                        Registrar(new SimboloInterno
                        {
                            Nombre = nombre!,
                            Kind = KindSimbolo.Variable,
                            Scope = scope,
                            Linea = linea,
                            Doc = doc
                        });
                    }
                    continue;
                }
            }

            if (ReIntercambio.IsMatch(st.Enmascarado)) continue;
            if (ReIncremento.IsMatch(st.Enmascarado)) continue;

            Match dictMatch = ReAsignacionDiccionario.Match(st.Enmascarado);
            if (dictMatch.Success)
            {
                string? nombre = SliceDe(st.Original, dictMatch.Groups[1]);
                if (!string.IsNullOrEmpty(nombre) && !EsReservada(nombre))
                {
                    Scope scope = ScopeAsignacion(nombre!, scopes, nombresRaiz, raiz);
                    Registrar(new SimboloInterno
                    {
                        Nombre = nombre!,
                        Kind = KindSimbolo.Variable,
                        Scope = scope,
                        Linea = linea,
                        Doc = doc
                    });
                    foreach (ClaveDiccionario clave in ExtraerClavesDiccionario(st.Original, st.Enmascarado, st.SinComentarios, linea))
                    {
                        DocBloque? keyDoc = ledger.TryGetValue(clave.Linea, out DocBloque? comp) ? comp : null;
                        bool anonima = clave.ParamsRaw is not null;
                        List<string>? parametros = anonima ? ParsearParametros(clave.ParamsRaw) : null;
                        List<LatParametro>? paramsDetail = anonima
                            ? ConstruirDetalleParametros(clave.ParamsRaw, parametros!, keyDoc)
                            : null;
                        Registrar(new SimboloInterno
                        {
                            Nombre = clave.Key,
                            Kind = KindSimbolo.LlaveDiccionario,
                            DocClass = anonima ? "metodo" : "miembro",
                            Scope = scope,
                            Linea = clave.Linea,
                            OwnerDict = nombre,
                            ParamsDetail = paramsDetail,
                            Doc = keyDoc,
                            Obsoleto = keyDoc?.Obsoleto,
                            Privado = keyDoc?.Privado
                        });
                    }
                }
                continue;
            }

            if (ReRetornarDiccionario.IsMatch(st.Enmascarado))
            {
                Scope? ownerFunction = scopes.AsEnumerable().Reverse().FirstOrDefault(s => s.Kind == ClaseScope.Funcion);
                string ownerDict = ownerFunction?.Name ?? "__retorno__";
                foreach (ClaveDiccionario clave in ExtraerClavesDiccionario(st.Original, st.Enmascarado, st.SinComentarios, linea))
                {
                    Registrar(new SimboloInterno
                    {
                        Nombre = clave.Key,
                        Kind = KindSimbolo.LlaveDiccionario,
                        Scope = ownerFunction ?? raiz,
                        Linea = clave.Linea,
                        OwnerDict = ownerDict
                    });
                }
                continue;
            }

            Match asigMatch = ReAsignacion.Match(st.Enmascarado);
            if (asigMatch.Success)
            {
                string? nombre = SliceDe(st.Original, asigMatch.Groups[1]);
                string? operador = SliceDe(st.Enmascarado, asigMatch.Groups[2]);
                string rhs = SliceDe(st.SinComentarios, asigMatch.Groups[3]) ?? "";
                if (string.IsNullOrEmpty(nombre) || EsReservada(nombre) || string.IsNullOrEmpty(operador)) continue;

                Match anonimo = ReRhsAnonimo.Match(rhs);
                KindSimbolo kind = KindSimbolo.Variable;
                string docClass = "variable";
                List<LatParametro>? paramsDetail = null;
                if (anonimo.Success)
                {
                    bool unaLinea = RePalabraRet.IsMatch(rhs) && RePalabraFin.IsMatch(rhs);
                    kind = unaLinea ? KindSimbolo.Lambda : KindSimbolo.FuncionAnonima;
                    docClass = "funcion";
                    string rawParams = anonimo.Groups[1].Value;
                    List<string> parametros = ParsearParametros(rawParams);
                    paramsDetail = ConstruirDetalleParametros(rawParams, parametros, doc);
                }

                Scope scope = ScopeAsignacion(nombre!, scopes, nombresRaiz, raiz);
                Registrar(new SimboloInterno
                {
                    Nombre = nombre!,
                    Kind = kind,
                    DocClass = docClass,
                    Scope = scope,
                    Linea = linea,
                    ParamsDetail = paramsDetail,
                    Doc = doc
                });
            }
        }

        // Vincula documentación a claves de diccionario que no la recibieron en la primera pasada.
        foreach (SimboloInterno simbolo in simbolos)
        {
            if (simbolo.Kind != KindSimbolo.LlaveDiccionario || simbolo.Doc is not null) continue;
            if (!ledger.TryGetValue(simbolo.Linea, out DocBloque? comp)) continue;
            simbolo.Doc = comp;
            simbolo.Obsoleto = comp.Obsoleto;
            simbolo.Privado = comp.Privado;
        }

        var exportados = new List<LatSimbolo>(simbolos.Count);
        foreach (SimboloInterno s in simbolos)
        {
            if (s.Kind == KindSimbolo.Variable && !ReferenceEquals(s.Scope, raiz)) continue;
            string clase = s.DocClass ?? ClaseLatDoc(s.Kind);
            bool conFirma = clase is "funcion" or "metodo" or "clase";
            List<LatParametro> parametros = s.ParamsDetail ?? new List<LatParametro>();
            exportados.Add(new LatSimbolo
            {
                Nombre = s.Nombre,
                Clase = clase,
                Contenedor = s.OwnerClass ?? s.OwnerDict,
                Firma = conFirma ? FirmaConDefaults(s.Nombre, parametros) : s.Nombre,
                Descripcion = s.Doc?.Descripcion,
                Parametros = parametros,
                Retorno = s.Doc?.Retorno is null ? null : new LatRetorno(s.Doc.Retorno.Tipo, s.Doc.Retorno.Descripcion),
                Ejemplos = s.Doc?.Ejemplos ?? (IReadOnlyList<string>)Array.Empty<string>(),
                Obsoleto = s.Obsoleto ?? s.Doc?.Obsoleto,
                Privado = s.Privado ?? false,
                Linea = s.Linea
            });
        }

        return new LatDocumento
        {
            Nombre = nombreModulo,
            Resumen = resumenModulo,
            AdvertenciaModulo = advertenciaModulo,
            Simbolos = exportados
        };
    }

    /// <summary>
    /// Convierte el atributo Args de una función de plugin (p. ej. "ref, [formato]") en
    /// la lista de parámetros del esquema latdoc. Los corchetes marcan argumentos opcionales.
    /// </summary>
    public static IReadOnlyList<LatParametro> ParsearArgumentos(string? argumentos)
    {
        var lista = new List<LatParametro>();
        if (string.IsNullOrWhiteSpace(argumentos)) return lista;
        foreach (string crudo in argumentos.Split(','))
        {
            string token = crudo.Trim();
            if (token.Length >= 2 && token[0] == '[' && token[^1] == ']')
                token = token[1..^1].Trim();
            if (token.Length == 0) continue;
            string nombre = token;
            string? porDefecto = null;
            int igual = token.IndexOf('=');
            if (igual > 0)
            {
                nombre = token[..igual].Trim();
                string defecto = token[(igual + 1)..].Trim();
                porDefecto = defecto.Length > 0 ? defecto : null;
            }
            if (nombre.Length > 0)
                lista.Add(new LatParametro(nombre, porDefecto, null, null));
        }
        return lista;
    }

    /// <summary>Formato "latdoc" (esquema 1) para un módulo .lat.</summary>
    public static string ADocumentoLatDoc(LatDocumento documento) =>
        LatDocJson.Serializar("lat", documento.Nombre, documento.Resumen, documento.Simbolos);

    /// <summary>Lista de funciones/métodos de un módulo .lat con el mismo contrato que inspector.funciones(.dll).</summary>
    public static LatinoList AFunciones(LatDocumento documento)
    {
        var lista = new List<LatinoObject>();
        foreach (LatSimbolo s in documento.Simbolos)
        {
            if (s.Clase is not ("funcion" or "metodo")) continue;
            string? argumentos = s.Parametros.Count == 0
                ? null
                : string.Join(", ", s.Parametros.Select(p => p.PorDefecto is null ? p.Nombre : p.Nombre + " = " + p.PorDefecto));
            lista.Add(InspectorValores.Dic(
                ("nombre", new LatinoString(s.Nombre)),
                ("modulo", InspectorValores.CadenaONulo(s.Contenedor)),
                ("argumentos", InspectorValores.CadenaONulo(argumentos)),
                ("ayuda", InspectorValores.CadenaONulo(s.Descripcion)),
                ("retorno", InspectorValores.CadenaONulo(s.Retorno?.Tipo))));
        }
        return new LatinoList(lista);
    }

    /// <summary>Referencia markdown legible de un módulo .lat.</summary>
    public static string ADocumentoMarkdown(LatDocumento documento)
    {
        var sb = new StringBuilder();
        sb.Append("# ").Append(documento.Nombre).Append('\n').Append('\n');
        if (!string.IsNullOrEmpty(documento.Resumen))
            sb.Append(documento.Resumen).Append('\n').Append('\n');
        if (documento.AdvertenciaModulo)
        {
            sb.Append("> **Aviso:** falta una línea en blanco después del bloque `@modulo` para separarlo ")
              .Append("del comentario de la siguiente declaración.").Append('\n').Append('\n');
        }

        sb.Append("## Símbolos").Append('\n').Append('\n');
        if (documento.Simbolos.Count == 0)
        {
            sb.Append("El módulo no declara símbolos documentables.").Append('\n');
            return sb.ToString();
        }

        sb.Append("| Símbolo | Clase | Contenedor | Firma | Descripción |\n");
        sb.Append("| --- | --- | --- | --- | --- |\n");
        foreach (LatSimbolo s in documento.Simbolos)
        {
            sb.Append("| `").Append(EscaparCelda(s.Nombre)).Append("`")
              .Append(" | ").Append(s.Clase)
              .Append(" | ").Append(s.Contenedor is null ? "—" : "`" + EscaparCelda(s.Contenedor) + "`")
              .Append(" | `").Append(EscaparCelda(s.Firma)).Append("`")
              .Append(" | ").Append(EscaparCelda(s.Descripcion))
              .Append(" |\n");
        }

        sb.Append('\n').Append("## Detalle").Append('\n').Append('\n');
        foreach (LatSimbolo s in documento.Simbolos)
        {
            sb.Append("### `").Append(s.Firma).Append('`').Append('\n').Append('\n');
            sb.Append("- **Clase:** ").Append(s.Clase).Append('\n');
            if (s.Contenedor is not null)
                sb.Append("- **Contenedor:** `").Append(s.Contenedor).Append("`\n");
            if (s.Linea is not null)
                sb.Append("- **Línea:** ").Append(s.Linea.Value).Append('\n');
            if (s.Obsoleto is not null)
            {
                sb.Append("- **Obsoleto:** ");
                sb.Append(s.Obsoleto.Length == 0 ? "sí" : EscaparCelda(s.Obsoleto));
                sb.Append('\n');
            }
            if (s.Privado) sb.Append("- **Privado:** sí\n");
            sb.Append('\n');

            if (!string.IsNullOrEmpty(s.Descripcion))
                sb.Append(s.Descripcion).Append('\n').Append('\n');

            if (s.Parametros.Count > 0)
            {
                sb.Append("**Parámetros:**\n\n");
                sb.Append("| Nombre | Tipo | Por defecto | Descripción |\n");
                sb.Append("| --- | --- | --- | --- |\n");
                foreach (LatParametro p in s.Parametros)
                {
                    sb.Append("| `").Append(EscaparCelda(p.Nombre)).Append("`")
                      .Append(" | ").Append(p.Tipo is null ? "—" : "`" + EscaparCelda(p.Tipo) + "`")
                      .Append(" | ").Append(p.PorDefecto is null ? "—" : "`" + EscaparCelda(p.PorDefecto) + "`")
                      .Append(" | ").Append(EscaparCelda(p.Descripcion))
                      .Append(" |\n");
                }
                sb.Append('\n');
            }

            if (s.Retorno is not null)
            {
                sb.Append("**Retorno:** ");
                if (s.Retorno.Tipo is not null)
                    sb.Append('`').Append(EscaparCelda(s.Retorno.Tipo)).Append('`');
                if (s.Retorno.Tipo is not null && s.Retorno.Descripcion is not null) sb.Append(" — ");
                if (s.Retorno.Descripcion is not null)
                    sb.Append(EscaparCelda(s.Retorno.Descripcion));
                if (s.Retorno.Tipo is null && s.Retorno.Descripcion is null) sb.Append('—');
                sb.Append('\n').Append('\n');
            }

            if (s.Ejemplos.Count > 0)
            {
                sb.Append("**Ejemplos:**\n\n");
                foreach (string ejemplo in s.Ejemplos)
                    sb.Append("```\n").Append(ejemplo).Append("\n```\n\n");
            }
        }
        return sb.ToString();
    }

    #endregion

    #region Normalización, preprocesado y sentencias

    private static string Normalizar(string texto)
    {
        if (texto.Length > 0 && texto[0] == '\uFEFF') texto = texto[1..];
        try
        {
            return texto.IsNormalized(NormalizationForm.FormC) ? texto : texto.Normalize(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            return texto;
        }
    }

    private sealed class Vista
    {
        public string Original = "";
        public string Enmascarado = "";
        public string SinComentarios = "";
        public string EnmascaradoDoc = "";
    }

    private static Vista Preprocesar(string original)
    {
        var sbMask = new StringBuilder(original.Length);
        var sbNo = new StringBuilder(original.Length);
        var sbDoc = new StringBuilder(original.Length);
        int length = original.Length;
        int plainStart = 0;
        int i = 0;

        void CopiarPlano(int hasta, int desde)
        {
            if (hasta <= desde) return;
            string slice = original.Substring(desde, hasta - desde);
            sbMask.Append(slice);
            sbNo.Append(slice);
            sbDoc.Append(slice);
        }

        void Comentario(int desde, int hasta, bool enmascararEnDoc)
        {
            string slice = original.Substring(desde, hasta - desde);
            string blank = Blanquear(slice);
            sbMask.Append(blank);
            sbNo.Append(blank);
            sbDoc.Append(enmascararEnDoc ? blank : slice);
        }

        void Cadena(int desde, int hasta)
        {
            string slice = original.Substring(desde, hasta - desde);
            string blank = Blanquear(slice);
            sbMask.Append(blank);
            sbNo.Append(slice);
            sbDoc.Append(blank);
        }

        while (i < length)
        {
            char c = original[i];
            char next = i + 1 < length ? original[i + 1] : '\0';

            if (c == '#' || (c == '/' && next == '/'))
            {
                int start = i;
                while (i < length && original[i] != '\n') i++;
                CopiarPlano(start, plainStart);
                Comentario(start, i, false);
                plainStart = i;
                continue;
            }

            if (c == '/' && next == '*')
            {
                int start = i;
                i += 2;
                while (i < length)
                {
                    if (original[i] == '*' && i + 1 < length && original[i + 1] == '/')
                    {
                        i += 2;
                        break;
                    }
                    i++;
                }
                CopiarPlano(start, plainStart);
                Comentario(start, i, true);
                plainStart = i;
                continue;
            }

            if (c == '"' || c == '\'')
            {
                int start = i;
                char quote = c;
                i++;
                while (i < length)
                {
                    char actual = original[i];
                    if (actual == '\\' && i + 1 < length)
                    {
                        i += 2;
                        continue;
                    }
                    if (actual == quote)
                    {
                        i++;
                        break;
                    }
                    i++;
                }
                CopiarPlano(start, plainStart);
                Cadena(start, i);
                plainStart = i;
                continue;
            }

            i++;
        }

        CopiarPlano(length, plainStart);

        return new Vista
        {
            Original = original,
            Enmascarado = sbMask.ToString(),
            SinComentarios = sbNo.ToString(),
            EnmascaradoDoc = sbDoc.ToString()
        };
    }

    private static string Blanquear(string slice)
    {
        if (slice.Length == 0) return slice;
        var chars = slice.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            if (chars[i] != '\n') chars[i] = ' ';
        }
        return new string(chars);
    }

    private sealed class Sentencia
    {
        public string Enmascarado = "";
        public string SinComentarios = "";
        public string Original = "";
        public int Linea;
    }

    private static int[] ConstruirLineStarts(string texto)
    {
        var starts = new List<int> { 0 };
        for (int i = 0; i < texto.Length; i++)
        {
            if (texto[i] == '\n') starts.Add(i + 1);
        }
        return starts.ToArray();
    }

    private static int LineaDeOffset(int offset, int[] lineStarts)
    {
        int low = 0;
        int high = lineStarts.Length - 1;
        while (low < high)
        {
            int mid = (low + high + 1) / 2;
            if (lineStarts[mid] <= offset) low = mid;
            else high = mid - 1;
        }
        return low + 1;
    }

    private static List<Sentencia> DividirSentencias(Vista vista)
    {
        string masked = vista.Enmascarado;
        string noComments = vista.SinComentarios;
        string original = vista.Original;
        int[] lineStarts = ConstruirLineStarts(original);
        var sentencias = new List<Sentencia>();
        int start = 0;
        int parens = 0;
        int brackets = 0;
        int braces = 0;

        void Emitir(int from, int to)
        {
            if (to <= from) return;
            string chunk = noComments.Substring(from, to - from);
            int first = -1;
            for (int k = 0; k < chunk.Length; k++)
            {
                if (!EsEspacioJs(chunk[k]))
                {
                    first = k;
                    break;
                }
            }
            if (first < 0) return;
            int absolute = from + first;
            sentencias.Add(new Sentencia
            {
                Enmascarado = masked.Substring(absolute, to - absolute),
                SinComentarios = noComments.Substring(absolute, to - absolute),
                Original = original.Substring(absolute, to - absolute),
                Linea = LineaDeOffset(absolute, lineStarts)
            });
        }

        for (int i = 0; i < masked.Length; i++)
        {
            char c = masked[i];
            if (c == '(') parens++;
            else if (c == ')') parens = Math.Max(0, parens - 1);
            else if (c == '[') brackets++;
            else if (c == ']') brackets = Math.Max(0, brackets - 1);
            else if (c == '{') braces++;
            else if (c == '}') braces = Math.Max(0, braces - 1);

            bool enNivelSuperior = parens == 0 && brackets == 0 && braces == 0;
            if (c == ';' && enNivelSuperior)
            {
                Emitir(start, i);
                start = i + 1;
            }
            else if (c == '\n' && enNivelSuperior)
            {
                Emitir(start, i);
                start = i + 1;
            }
        }
        Emitir(start, masked.Length);
        return sentencias;
    }

    #endregion

    #region Ámbitos de bloque

    private enum ClaseScope { Raiz, Funcion, Clase, Bloque }

    private sealed class Scope
    {
        private static int _siguienteId;
        public ClaseScope Kind;
        public string? Name;
        public int StartLine;
        public int EndLine;
        public int Id = Interlocked.Increment(ref _siguienteId);
    }

    private sealed class BloqueScope
    {
        public string Keyword = "";
        public string Closer = "fin";
        public Scope Scope = null!;
    }

    private sealed class RastreadorBloques
    {
        public readonly Scope Raiz;
        public readonly List<BloqueScope> Bloques = new();
        private readonly List<Scope>[] _lineScopes;

        public RastreadorBloques(string enmascarado)
        {
            string[] lines = enmascarado.Split('\n');
            int lineCount = lines.Length;
            Raiz = new Scope { Kind = ClaseScope.Raiz, StartLine = 1, EndLine = lineCount };
            var pila = new List<BloqueScope>();

            for (int index = 0; index < lines.Length; index++)
            {
                string line = lines[index];
                int lineNumber = index + 1;
                string trimmed = line.Trim();
                if (trimmed.Length == 0) continue;

                string? token = PrimerToken(line);

                if (token is "fin" or "hasta")
                {
                    string closer = token;
                    int closeIndex = -1;
                    for (int k = pila.Count - 1; k >= 0; k--)
                    {
                        if (pila[k].Closer == closer)
                        {
                            closeIndex = k;
                            break;
                        }
                    }
                    if (closeIndex >= 0)
                    {
                        for (int k = pila.Count - 1; k >= closeIndex; k--)
                        {
                            pila[k].Scope.EndLine = lineNumber;
                            pila.RemoveAt(k);
                        }
                    }
                    continue;
                }

                if (token is not null && IntermediasDeBloque.Contains(token))
                {
                    // sino/osi/caso/otro/defecto/atrapar no abren un ámbito nuevo.
                    continue;
                }

                if (token is null || !AperturasDeBloque.Contains(token)) continue;

                // Funciones y lambdas de una sola línea se abren y cierran en la misma.
                if ((token == "fun" || token == "funcion") && RePalabraFin.IsMatch(trimmed)) continue;

                string? nombre = null;
                if (token is "funcion" or "fun")
                {
                    Match m = ReFuncionNombrada.Match(line);
                    if (m.Success) nombre = m.Groups[1].Value;
                }
                else if (token == "clase")
                {
                    Match m = ReClase.Match(line);
                    if (m.Success) nombre = m.Groups[1].Value;
                }
                else if (token == "constructor")
                {
                    nombre = "constructor";
                }

                var scope = new Scope
                {
                    Kind = token is "funcion" or "fun" or "constructor" ? ClaseScope.Funcion
                        : token == "clase" ? ClaseScope.Clase : ClaseScope.Bloque,
                    Name = nombre,
                    StartLine = lineNumber,
                    EndLine = lineCount
                };
                var registro = new BloqueScope
                {
                    Keyword = token,
                    Closer = token == "repetir" ? "hasta" : "fin",
                    Scope = scope
                };
                Bloques.Add(registro);
                pila.Add(registro);
            }

            var abiertos = new List<Scope>[lineCount + 2];
            var cerrados = new List<Scope>[lineCount + 2];
            for (int k = 0; k < abiertos.Length; k++)
            {
                abiertos[k] = new List<Scope>();
                cerrados[k] = new List<Scope>();
            }
            foreach (BloqueScope bloque in Bloques)
            {
                int inicio = Math.Max(1, Math.Min(lineCount, bloque.Scope.StartLine));
                int fin = Math.Max(1, Math.Min(lineCount, bloque.Scope.EndLine));
                abiertos[inicio].Add(bloque.Scope);
                cerrados[fin + 1].Add(bloque.Scope);
            }

            _lineScopes = new List<Scope>[lineCount + 1];
            var activos = new List<Scope>();
            for (int line = 1; line <= lineCount; line++)
            {
                foreach (Scope scope in cerrados[line]) activos.Remove(scope);
                foreach (Scope scope in abiertos[line]) activos.Add(scope);
                var lista = new List<Scope>(activos.Count + 1) { Raiz };
                lista.AddRange(activos);
                _lineScopes[line] = lista;
            }
        }

        public List<Scope> EnclosingScopes(int line)
        {
            if (line >= 1 && line < _lineScopes.Length) return _lineScopes[line];
            return new List<Scope> { Raiz };
        }

        public Scope? BuscarScopeFuncion(int line, string nombre)
        {
            foreach (BloqueScope bloque in Bloques)
            {
                if ((bloque.Keyword == "funcion" || bloque.Keyword == "fun") &&
                    bloque.Scope.StartLine == line && bloque.Scope.Name == nombre)
                    return bloque.Scope;
            }
            return null;
        }
    }

    private static Scope NuevoScope(ClaseScope kind, string? nombre, int startLine, int endLine) =>
        new() { Kind = kind, Name = nombre, StartLine = startLine, EndLine = endLine };

    private static string? ClaseActual(List<Scope> scopes)
    {
        for (int i = scopes.Count - 1; i >= 0; i--)
        {
            if (scopes[i].Kind == ClaseScope.Clase) return scopes[i].Name;
        }
        return null;
    }

    private static Scope ScopeAsignacion(string nombre, List<Scope> scopes, HashSet<string> nombresRaiz, Scope raiz)
    {
        Scope? functionScope = null;
        for (int i = scopes.Count - 1; i >= 0; i--)
        {
            if (scopes[i].Kind == ClaseScope.Funcion)
            {
                functionScope = scopes[i];
                break;
            }
        }
        if (functionScope is null) return raiz;
        if (nombresRaiz.Contains(nombre)) return raiz;
        return functionScope;
    }

    #endregion

    #region Doc-comments ##

    private sealed class DocParam
    {
        public string Nombre = "";
        public string? Tipo;
        public string? Descripcion;
    }

    private sealed class DocRetorno
    {
        public string? Tipo;
        public string? Descripcion;
    }

    private sealed class DocBloque
    {
        public string? Descripcion;
        public List<DocParam> Parametros = new();
        public DocRetorno? Retorno;
        public string? Tipo;
        public List<string> Ejemplos = new();
        public string? Obsoleto;
        public bool Privado;
        public bool EsModulo;
        public int StartLine;
        public int EndLine;
        public bool ModuloCandidato;
        public string? Resumen;
        public bool AdvertenciaModulo;
    }

    private sealed class BloqueCrudo
    {
        public int StartLine;
        public int EndLine;
        public List<string> Lines = new();
    }

    private static (List<DocBloque> Componentes, string? ResumenModulo, bool AdvertenciaModulo) ExtraerDocComments(string original, string maskedDoc)
    {
        string[] rawLines = original.Split('\n');
        string[] maskedLines = maskedDoc.Split('\n');
        var bloques = new List<BloqueCrudo>();
        BloqueCrudo? actual = null;

        for (int index = 0; index < rawLines.Length; index++)
        {
            string raw = QuitarCrFinal(rawLines[index]);
            string maskedLine = index < maskedLines.Length ? QuitarCrFinal(maskedLines[index]) : "";
            Match m = ReDocMarker.Match(raw);
            bool esDoc = false;
            if (m.Success)
            {
                int markerStart = raw.IndexOf("##", StringComparison.Ordinal);
                if (markerStart >= 0 && markerStart + 2 <= maskedLine.Length &&
                    maskedLine.Substring(markerStart, 2) == "##")
                    esDoc = true;
            }

            if (esDoc)
            {
                string cleaned = m.Groups[1].Value;
                if (cleaned.Length > 0 && (cleaned[0] == ' ' || cleaned[0] == '\t')) cleaned = cleaned[1..];
                if (actual is null)
                {
                    actual = new BloqueCrudo { StartLine = index + 1, EndLine = index + 1 };
                    actual.Lines.Add(cleaned);
                    bloques.Add(actual);
                }
                else
                {
                    actual.EndLine = index + 1;
                    actual.Lines.Add(cleaned);
                }
            }
            else
            {
                actual = null;
            }
        }

        BloqueCrudo? candidato = null;
        if (bloques.Count > 0 && bloques[0].StartLine == 1 && bloques[0].Lines.Any(l => ReInicioModulo.IsMatch(l)))
            candidato = bloques[0];

        var componentes = new List<DocBloque>(bloques.Count);
        foreach (BloqueCrudo bloque in bloques)
        {
            DocBloque parsed = ParsearBloque(bloque.Lines, bloque.StartLine, bloque.EndLine);
            bool esCandidato = ReferenceEquals(bloque, candidato);
            if (candidato is not null && bloque.StartLine <= candidato.EndLine)
            {
                parsed.EsModulo = esCandidato;
                if (!parsed.EsModulo) parsed.Descripcion = null;
            }
            parsed.ModuloCandidato = esCandidato;
            parsed.Resumen = parsed.EsModulo ? parsed.Descripcion : null;
            componentes.Add(parsed);
        }

        bool advertenciaModulo = false;
        if (candidato is not null)
        {
            int indice = bloques.IndexOf(candidato);
            int etiquetaModulo = candidato.Lines.FindIndex(l => ReInicioModulo.IsMatch(l));
            bool tieneLineasFinales = etiquetaModulo >= 0 && etiquetaModulo < candidato.Lines.Count - 1;
            DocBloque? siguiente = indice + 1 < componentes.Count ? componentes[indice + 1] : null;
            bool siguienteAdyacente = siguiente is not null && siguiente.StartLine <= candidato.EndLine + 1;
            advertenciaModulo = tieneLineasFinales || siguienteAdyacente;
            componentes[indice].AdvertenciaModulo = advertenciaModulo;
        }

        DocBloque? modulo = componentes.FirstOrDefault(c => c.ModuloCandidato);
        return (componentes, modulo?.Resumen, advertenciaModulo);
    }

    private static DocBloque ParsearBloque(List<string> lines, int startLine, int endLine)
    {
        var descriptionLines = new List<string>();
        var parametros = new List<DocParam>();
        DocRetorno? retorno = null;
        string? tipo = null;
        var ejemplos = new List<string>();
        string? obsoleto = null;
        bool privado = false;
        bool esModulo = false;
        List<string>? currentExample = null;
        string? currentTag = null;
        DocParam? currentParam = null;
        DocRetorno? currentReturn = null;
        bool currentTipoPending = false;
        string? currentModuloText = null;
        var pendingRawLines = new List<string>();

        static void AgregarDescripcion(DocParam target, string extra) =>
            target.Descripcion = string.IsNullOrEmpty(target.Descripcion) ? extra : target.Descripcion + "\n" + extra;

        static void AgregarDescripcionRetorno(DocRetorno target, string extra) =>
            target.Descripcion = string.IsNullOrEmpty(target.Descripcion) ? extra : target.Descripcion + "\n" + extra;

        void FlushPending()
        {
            if (pendingRawLines.Count == 0) return;
            string extra = string.Join("\n", pendingRawLines).Trim();
            pendingRawLines.Clear();
            if (extra.Length == 0) return;
            if (currentParam is not null) AgregarDescripcion(currentParam, extra);
            else if (currentReturn is not null) AgregarDescripcionRetorno(currentReturn, extra);
            else if (currentTag == "obsoleto") obsoleto = string.IsNullOrEmpty(obsoleto) ? extra : obsoleto + "\n" + extra;
            else if (currentTag == "modulo")
            {
                // Solo la línea de @modulo describe el módulo; sin línea en blanco de
                // separación, las líneas siguientes pertenecen a la declaración posterior.
                descriptionLines.AddRange(extra.Split('\n'));
            }
            else if (currentTipoPending && string.IsNullOrEmpty(tipo)) tipo = extra;
        }

        foreach (string raw in lines)
        {
            Match m = ReEtiquetaDoc.Match(raw);
            if (m.Success)
            {
                FlushPending();
                if (currentExample is not null)
                {
                    ejemplos.Add(string.Join("\n", currentExample).TrimEnd());
                    currentExample = null;
                }
                currentTag = m.Groups[1].Value;
                currentParam = null;
                currentReturn = null;
                currentTipoPending = false;
                currentModuloText = null;
                string rest = m.Groups[2].Value.TrimStart();
                switch (currentTag)
                {
                    case "param":
                    {
                        Match nm = ReNombreParametro.Match(rest);
                        string nombre = nm.Success ? nm.Groups[1].Value : rest.Trim();
                        var (paramTipo, paramDesc) = ParsearTipoYTexto(nm.Success ? nm.Groups[2].Value : "");
                        currentParam = new DocParam { Nombre = nombre, Tipo = paramTipo, Descripcion = paramDesc };
                        parametros.Add(currentParam);
                        break;
                    }
                    case "retorna":
                    case "retorno":
                    {
                        var (retTipo, retDesc) = ParsearTipoYTexto(rest);
                        currentReturn = new DocRetorno { Tipo = retTipo, Descripcion = retDesc };
                        retorno = currentReturn;
                        break;
                    }
                    case "tipo":
                    {
                        var (tipoDeclarado, _) = ParsearTipoYTexto(rest);
                        tipo = tipoDeclarado;
                        currentTipoPending = tipoDeclarado is null;
                        break;
                    }
                    case "ejemplo":
                    {
                        currentExample = new List<string>();
                        string trailing = rest.TrimEnd();
                        if (trailing.Length > 0) currentExample.Add(trailing);
                        break;
                    }
                    case "obsoleto":
                        obsoleto = rest.TrimEnd();
                        break;
                    case "privado":
                        privado = true;
                        break;
                    case "modulo":
                        esModulo = true;
                        currentModuloText = rest.TrimEnd();
                        break;
                }
                continue;
            }

            if (currentExample is not null) currentExample.Add(raw);
            else if (currentTag is null) descriptionLines.Add(raw);
            else pendingRawLines.Add(raw);
        }
        FlushPending();
        if (currentExample is not null) ejemplos.Add(string.Join("\n", currentExample).TrimEnd());

        string? descripcion = DescripcionLimpia(descriptionLines);
        if (esModulo && currentModuloText is not null)
        {
            string moduloText = currentModuloText.Trim();
            if (moduloText.Length > 0) descripcion = moduloText;
        }

        return new DocBloque
        {
            Descripcion = descripcion,
            Parametros = parametros,
            Retorno = retorno,
            Tipo = tipo,
            Ejemplos = ejemplos,
            Obsoleto = obsoleto,
            Privado = privado,
            EsModulo = esModulo,
            StartLine = startLine,
            EndLine = endLine
        };
    }

    private static string? DescripcionLimpia(List<string> lines)
    {
        string joined = string.Join("\n", lines).Trim();
        if (joined.Length == 0) return null;
        string parrafo = ReSeparadorParrafo.Split(joined)[0].Trim();
        return parrafo.Length > 0 ? parrafo : null;
    }

    private static (string? Tipo, string? Descripcion) ParsearTipoYTexto(string raw)
    {
        string trimmed = raw.Trim();
        Match m = ReTipoEntreLlaves.Match(trimmed);
        if (m.Success)
        {
            string tipo = m.Groups[1].Value.Trim();
            string texto = m.Groups[2].Value.Trim();
            return (tipo.Length > 0 ? tipo : null, texto.Length > 0 ? texto : null);
        }
        return (null, trimmed.Length > 0 ? trimmed : null);
    }

    private static string QuitarCrFinal(string s) =>
        s.Length > 0 && s[^1] == '\r' ? s[..^1] : s;

    #endregion

    #region Extracción de símbolos

    private enum KindSimbolo { Variable, Funcion, FuncionAnonima, Lambda, Metodo, Clase, Propiedad, LlaveDiccionario }

    private sealed class SimboloInterno
    {
        public string Nombre = "";
        public KindSimbolo Kind;
        public string? DocClass;
        public Scope Scope = null!;
        public int Linea;
        public string? OwnerClass;
        public string? OwnerDict;
        public List<LatParametro>? ParamsDetail;
        public DocBloque? Doc;
        public string? Obsoleto;
        public bool? Privado;
    }

    private static void RegistrarSimbolo(
        SimboloInterno borrador,
        List<SimboloInterno> simbolos,
        Dictionary<string, SimboloInterno> porClave,
        HashSet<string> nombresRaiz,
        Scope raiz)
    {
        string familia = borrador.Kind == KindSimbolo.Variable ? "variable" : borrador.Kind.ToString();
        string clave = familia + "|" + borrador.Scope.Id + "|" + (borrador.OwnerClass ?? "") + "|" +
                       (borrador.OwnerDict ?? "") + "|" + borrador.Nombre;

        if (porClave.TryGetValue(clave, out SimboloInterno? existente))
        {
            if (borrador.ParamsDetail is { Count: > 0 }) existente.ParamsDetail = borrador.ParamsDetail;
            if (borrador.Doc is not null && (existente.Doc is null || borrador.Linea == existente.Linea))
            {
                existente.Doc = borrador.Doc;
                existente.Obsoleto = borrador.Obsoleto ?? borrador.Doc.Obsoleto;
                existente.Privado = borrador.Privado ?? borrador.Doc.Privado;
            }
            return;
        }

        var simbolo = new SimboloInterno
        {
            Nombre = borrador.Nombre,
            Kind = borrador.Kind,
            DocClass = borrador.DocClass,
            Scope = borrador.Scope,
            Linea = borrador.Linea,
            OwnerClass = borrador.OwnerClass,
            OwnerDict = borrador.OwnerDict,
            ParamsDetail = borrador.ParamsDetail
        };
        if (borrador.Doc is not null)
        {
            simbolo.Doc = borrador.Doc;
            simbolo.Obsoleto = borrador.Obsoleto ?? borrador.Doc.Obsoleto;
            simbolo.Privado = borrador.Privado ?? borrador.Doc.Privado;
        }
        simbolos.Add(simbolo);
        porClave[clave] = simbolo;
        if (ReferenceEquals(borrador.Scope, raiz)) nombresRaiz.Add(simbolo.Nombre);
    }

    private static string ClaseLatDoc(KindSimbolo kind) => kind switch
    {
        KindSimbolo.Funcion or KindSimbolo.FuncionAnonima or KindSimbolo.Lambda => "funcion",
        KindSimbolo.Metodo => "metodo",
        KindSimbolo.Clase => "clase",
        KindSimbolo.Propiedad or KindSimbolo.LlaveDiccionario => "miembro",
        _ => "variable"
    };

    private static string FirmaConDefaults(string nombre, List<LatParametro> parametros)
    {
        var partes = parametros.Select(p => p.PorDefecto is not null ? p.Nombre + " = " + p.PorDefecto : p.Nombre);
        return nombre + "(" + string.Join(", ", partes) + ")";
    }

    private sealed class ClaveDiccionario
    {
        public string Key = "";
        public int Linea;
        public string? ParamsRaw;
    }

    private static List<ClaveDiccionario> ExtraerClavesDiccionario(string original, string masked, string noComments, int baseLine)
    {
        var claves = new List<ClaveDiccionario>();
        foreach (Match m in ReClaveDiccionario.Matches(original))
        {
            string raw = m.Groups[2].Value;
            int index = m.Index;
            int line = baseLine + ContarSaltos(original, index);
            int after = index + m.Length;
            string? paramsRaw = ParametrosFuncionAnonima(masked, noComments, after);
            string key = ReEscape.Replace(raw, "$1");
            claves.Add(new ClaveDiccionario { Key = key, Linea = line, ParamsRaw = paramsRaw });
        }
        return claves;
    }

    private static int ContarSaltos(string texto, int hasta)
    {
        int count = 0;
        for (int i = 0; i < hasta && i < texto.Length; i++)
        {
            if (texto[i] == '\n') count++;
        }
        return count;
    }

    private static string? ParametrosFuncionAnonima(string masked, string noComments, int from)
    {
        int i = from;
        while (i < masked.Length && EsEspacioJs(masked[i])) i++;
        if (i >= masked.Length) return null;
        Match kw = ReInicioFuncionAnonima.Match(masked[i..]);
        if (!kw.Success) return null;
        i += kw.Length;
        while (i < masked.Length && EsEspacioJs(masked[i])) i++;
        if (i >= masked.Length || masked[i] != '(') return null;
        int depth = 0;
        int start = i + 1;
        for (int j = i; j < masked.Length; j++)
        {
            char c = masked[j];
            if (c == '(') depth++;
            else if (c == ')')
            {
                depth--;
                if (depth == 0) return noComments.Substring(start, j - start);
            }
        }
        return null;
    }

    #endregion

    #region Parámetros y tipos

    private static List<string> DividirParametrosCrudos(string? raw)
    {
        var parts = new List<string>();
        if (string.IsNullOrEmpty(raw) || raw.Trim().Length == 0) return parts;
        int depth = 0;
        char? quote = null;
        var current = new StringBuilder();
        for (int i = 0; i < raw.Length; i++)
        {
            char c = raw[i];
            if (quote is not null)
            {
                current.Append(c);
                if (c == '\\' && i + 1 < raw.Length)
                {
                    i++;
                    current.Append(raw[i]);
                }
                else if (c == quote)
                {
                    quote = null;
                }
                continue;
            }
            if (c == '"' || c == '\'')
            {
                quote = c;
                current.Append(c);
                continue;
            }
            if (c == '(' || c == '[' || c == '{') depth++;
            else if (c == ')' || c == ']' || c == '}') depth--;
            if (c == ',' && depth == 0)
            {
                parts.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(c);
            }
        }
        parts.Add(current.ToString());
        return parts;
    }

    private static int BuscarIgualSuperior(string part)
    {
        int depth = 0;
        char? quote = null;
        for (int i = 0; i < part.Length; i++)
        {
            char c = part[i];
            if (quote is not null)
            {
                if (c == '\\') i++;
                else if (c == quote) quote = null;
                continue;
            }
            if (c == '"' || c == '\'')
            {
                quote = c;
                continue;
            }
            if (c == '(' || c == '[' || c == '{') depth++;
            else if (c == ')' || c == ']' || c == '}') depth--;
            bool siguienteNoIgual = i + 1 >= part.Length || part[i + 1] != '=';
            bool anteriorNoOperador = i == 0 || (part[i - 1] != '!' && part[i - 1] != '<' && part[i - 1] != '>');
            if (c == '=' && depth == 0 && siguienteNoIgual && anteriorNoOperador) return i;
        }
        return -1;
    }

    private static (List<string> Parametros, List<LatParametro> Detalles) ParsearParametrosYDetalles(string? raw)
    {
        var parametros = new List<string>();
        var detalles = new List<LatParametro>();
        if (string.IsNullOrEmpty(raw) || raw.Trim().Length == 0) return (parametros, detalles);
        foreach (string part in DividirParametrosCrudos(raw))
        {
            string name = part.Split('=')[0].Trim();
            if (name.Length == 0 || EsReservada(name)) continue;
            parametros.Add(name);
            int equalsAt = BuscarIgualSuperior(part);
            string detailName = (equalsAt >= 0 ? part[..equalsAt] : part).Trim();
            string? porDefecto = equalsAt >= 0 ? part[(equalsAt + 1)..].Trim() : null;
            bool hasDefault = porDefecto is not null && porDefecto.Length > 0;
            string? tipo = hasDefault ? InferirTipo(porDefecto!) : null;
            detalles.Add(new LatParametro(detailName, hasDefault ? porDefecto : null, tipo == "desconocido" ? null : tipo, null));
        }
        return (parametros, detalles);
    }

    private static List<string> ParsearParametros(string? raw)
    {
        var list = new List<string>();
        if (string.IsNullOrEmpty(raw) || raw.Trim().Length == 0) return list;
        foreach (string part in DividirParametrosCrudos(raw))
        {
            string name = part.Split('=')[0].Trim();
            if (name.Length > 0 && !EsReservada(name)) list.Add(name);
        }
        return list;
    }

    private static List<LatParametro> ParsearDetalleParametros(string? raw)
    {
        var list = new List<LatParametro>();
        if (string.IsNullOrEmpty(raw) || raw.Trim().Length == 0) return list;
        foreach (string part in DividirParametrosCrudos(raw))
        {
            int equalsAt = BuscarIgualSuperior(part);
            string name = (equalsAt >= 0 ? part[..equalsAt] : part).Trim();
            string? porDefecto = equalsAt >= 0 ? part[(equalsAt + 1)..].Trim() : null;
            if (name.Length == 0 || EsReservada(name)) continue;
            bool hasDefault = porDefecto is not null && porDefecto.Length > 0;
            string? tipo = hasDefault ? InferirTipo(porDefecto!) : null;
            list.Add(new LatParametro(name, hasDefault ? porDefecto : null, tipo == "desconocido" ? null : tipo, null));
        }
        return list;
    }

    private static List<LatParametro> ConstruirDetalleParametros(
        string? raw,
        List<string> parametros,
        DocBloque? doc,
        List<LatParametro>? precalculado = null)
    {
        List<LatParametro> codeList = precalculado ?? ParsearDetalleParametros(raw);
        List<DocParam>? docParams = doc?.Parametros;
        var result = new List<LatParametro>(parametros.Count);
        foreach (string nombre in parametros)
        {
            LatParametro? code = codeList.FirstOrDefault(p => p.Nombre == nombre);
            DocParam? documented = docParams?.FirstOrDefault(p => p.Nombre == nombre);
            result.Add(new LatParametro(
                nombre,
                code?.PorDefecto,
                documented?.Tipo ?? code?.Tipo,
                documented?.Descripcion));
        }
        return result;
    }

    private static string InferirTipo(string rhs)
    {
        string value = rhs.Trim();
        if (value.Length == 0) return "nulo";
        if (value[0] == '"' || value[0] == '\'') return "texto";
        if (ReNumerico.IsMatch(value)) return "numero";
        if (ReBooleano.IsMatch(value)) return "logico";
        if (value == "nulo") return "nulo";
        if (ReMatriz.IsMatch(value)) return "matriz";
        if (value[0] == '[') return "lista";
        if (ReTuplaCrear.IsMatch(value)) return "tupla";
        if (EmpiezaYTerminaPar(value, '(', ')'))
        {
            string inner = value[1..^1].Trim();
            if (inner.Length == 0 || ContarComasSuperiores(inner) > 0) return "tupla";
        }
        if (value[0] == '{') return "diccionario";
        if (ReRhsFuncion.IsMatch(value))
            return RePalabraRet.IsMatch(value) && RePalabraFin.IsMatch(value) ? "lambda" : "funcion";
        Match exp = ReInstanciaExplicita.Match(value);
        if (exp.Success) return "instanciaDe:" + exp.Groups[1].Value;
        if (ReCastTexto.IsMatch(value)) return "texto";
        if (ReAnumero.IsMatch(value)) return "numero";
        if (ReAlogico.IsMatch(value)) return "logico";
        if (ReRango.IsMatch(value)) return "lista";
        return "desconocido";
    }

    private static bool EmpiezaYTerminaPar(string value, char open, char close)
    {
        if (value.Length < 2 || value[0] != open || value[^1] != close) return false;
        int depth = 0;
        for (int i = 0; i < value.Length; i++)
        {
            if (value[i] == open) depth++;
            else if (value[i] == close) depth--;
            if (depth == 0 && i < value.Length - 1) return false;
        }
        return true;
    }

    private static int ContarComasSuperiores(string value)
    {
        int count = 0;
        int parens = 0, brackets = 0, braces = 0;
        char? quote = null;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (quote is not null)
            {
                if (c == '\\') i++;
                else if (c == quote) quote = null;
                continue;
            }
            if (c == '"' || c == '\'')
            {
                quote = c;
                continue;
            }
            if (c == '(') parens++;
            else if (c == ')') parens--;
            else if (c == '[') brackets++;
            else if (c == ']') brackets--;
            else if (c == '{') braces++;
            else if (c == '}') braces--;
            else if (c == ',' && parens == 0 && brackets == 0 && braces == 0) count++;
        }
        return count;
    }

    #endregion

    #region Utilidades

    private static bool EsReservada(string nombre) => PalabrasReservadas.Contains(nombre);

    private static bool EsEspacioJs(char c) => char.IsWhiteSpace(c) || c == '\uFEFF';

    private static string? PrimerToken(string texto)
    {
        Match m = RePrimerToken.Match(texto);
        return m.Success ? m.Groups[1].Value : null;
    }

    private static string? SliceDe(string fuente, Group g) =>
        g.Success ? fuente.Substring(g.Index, g.Length) : null;

    private static string EscaparCelda(string? valor)
    {
        if (valor is null) return "—";
        return valor.Replace("\r\n", " ", StringComparison.Ordinal)
            .Replace('\n', ' ')
            .Replace('\r', ' ')
            .Replace("|", "\\|", StringComparison.Ordinal);
    }

    #endregion
}
