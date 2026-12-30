<p align="center">
  <img src="assets/banner-inspector.webp" alt="Latino.Plugin.Inspector — Inspección estática y auditoría de plugins para Latino.NET" width="100%">
</p>

# Latino.Plugin.Inspector (`inspector.dll`)

<p align="center">
  <a href="https://github.com/FrkL81/Latino.Plugin.Inspector/actions/workflows/ci.yml"><img src="https://github.com/FrkL81/Latino.Plugin.Inspector/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/FrkL81/Latino.Plugin.Inspector/releases/latest"><img src="https://img.shields.io/github/v/release/FrkL81/Latino.Plugin.Inspector?label=release" alt="Release"></a>
  <img alt=".NET 10" src="https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet&logoColor=white">
  <img alt="Latino.NET v1.0.81+" src="https://img.shields.io/badge/Latino.NET-v1.0.81%2B-50FA7B">
  <img alt="0 NuGets" src="https://img.shields.io/badge/NuGets-0-brightgreen">
  <img alt="Licencia MIT" src="https://img.shields.io/badge/licencia-MIT-blue">
</p>

## 1. Qué es `inspector.dll`

`inspector.dll` es el plugin oficial de **Latino.NET v1.0.81** para **inspección estática y auditoría de plugins `.dll` y módulos `.lat`** bajo el espacio de nombres `inspector.*` con **14 funciones** `[LatinoExtension]`. La versión actual es **v1.1.0**, que añade soporte `.lat` (doc-comments `##`) y el formato **`latdoc`** (`esquema: 1`) sin romper la compatibilidad con `v1.0.0`.

- **Inspección 100 % estática:** lee los binarios con `PEReader` + `MetadataReader` (`System.Reflection.Metadata`, parte del runtime .NET 10) mediante `FileStream(..., FileShare.Read)`. **Nunca** llama a `Assembly.Load*` sobre el archivo inspeccionado ni ejecuta el plugin: un `[ModuleInitializer]` en el binario auditado no se dispara.
- **Reemplaza formalmente a `sis.plugin("nombre")`:** `sis.plugin` queda descartado del roadmap (ADR-025, alineado con ADR-012); toda la información que ofrecía (y más) está en `inspector.examinar`, `inspector.funciones`, `inspector.version`, `inspector.esPlugin`, etc.
- **0 paquetes NuGet:** cero dependencias de terceros; solo el runtime .NET 10 y `Latino.Core` (aportado por el ejecutable `latino`). Por eso el ZIP distribuye únicamente `inspector.dll`, `LICENSE` y `README.md` (no hay `THIRD-PARTY-NOTICES.txt`).
- **167 ensamblados BCL embebidos:** la lista de ensamblados del targeting pack `Microsoft.NETCore.App` se genera al compilar y se incrusta como recurso (`Latino.Inspector.bcl_assemblies.txt`), de modo que `inspector.referencias()` clasifica `"bcl"`, `"latino"` o `"tercero"` también en ejecución *single-file* y sin tocar el sistema de archivos.
- **Detección de funciones idéntica a `PluginLoader`:** replica el escaneo de `PluginLoader.cs` (tipos públicos e internos, métodos `Public | Static`, atributo `Latino.Core.Types.LatinoExtensionAttribute`, firmas `(List<LatinoObject>)` o `(Interpreter, List<LatinoObject>)`, sin genéricos abiertos). Si un plugin omite `Returns` en el atributo, `inspector.funciones()` devuelve `retorno: nulo`; `inspector.documentar(..., "markdown")` lo muestra como `no declarado`.
- **Anti-suplantación:** `inspector.localizar(nombre)` reproduce el orden exacto de resolución de `incluir()` y señala cuándo un `.lat` o `.dll` local oculta a un plugin instalado.
- **Módulos `.lat` sin ejecutarlos (v1.1.0):** `inspector.funciones(ref)` y `inspector.documentar(ref, "latdoc" | "markdown" | "json")` aceptan módulos `.lat`. Un escáner léxico puro (cadenas, `/* */`, `#`/`//` y bloques `##`) extrae funciones, métodos, clases, miembros y variables con sus firmas y etiquetas `@param`, `@retorna`, `@tipo`, `@ejemplo`, `@obsoleto`, `@privado` y `@modulo`, **sin ejecutar el script**. El JSON `latdoc` (`esquema: 1`) es 100 % paritario con el corpus `test/doclat/` de `latino-simbolos v0.2.0`.
- **Auditoría heurística:** `inspector.capacidades(ref)` resume indicios de red, procesos, archivos, entorno, carga dinámica y código nativo (ver la advertencia de la sección 4).
- **Licencia:** MIT (ver sección 7).

## 2. Instalación

1. Descargue `inspector-v1.1.0.zip` desde [Releases](https://github.com/FrkL81/Latino.Plugin.Inspector/releases) (contiene `inspector.dll`, `LICENSE` y `README.md`).
2. Coloque **`inspector.dll`** en la carpeta `lib/` junto al ejecutable `latino`, o en la misma carpeta del script `.lat` (también se resuelve desde el directorio actual).
3. **No copie `Latino.Core.dll`:** el runtime lo aporta el propio `latino`. El plugin referencia `Latino.Core` con `Private=false` y no lo distribuye.
4. **Nombre en minúsculas obligatorio:** el ensamblado se llama exactamente `inspector.dll` (y el módulo `inspector`). En Linux y macOS el sistema de archivos distingue mayúsculas; no lo renombre a `Inspector.dll` ni `Latino.Plugin.Inspector.dll`.

Verifique la integridad del ZIP con `SHA256SUMS.txt` (UTF-8 sin BOM, LF estricto):

```bash
sha256sum -c SHA256SUMS.txt
# Windows PowerShell
Get-FileHash .\inspector-v1.1.0.zip -Algorithm SHA256
```

Uso básico:

```latino
incluir("inspector")
```

## 3. Inicio rápido

```latino
incluir("inspector")

# 1. Ficha completa de un plugin instalado, sin cargarlo ni ejecutarlo
ficha = inspector.examinar("latinodb")
escribir(ficha["nombre"])          # "latinodb"
escribir(ficha["version"])         # "1.0.0"
escribir(ficha["coreRequerido"])   # "1.0.81"
escribir(ficha["administrado"])    # cierto
escribir(ficha["esPlugin"])        # cierto
escribir(ficha["funciones"])       # 31

# 2. Funciones que incluir("latinodb") registraría, ordenadas ordinalmente
funciones = inspector.funciones("latinodb")
escribir(lista.longitud(funciones))
escribir(funciones[0]["nombre"])   # "latinodb.colecciones"
escribir(funciones[0]["ayuda"])

# 3. ¿Es compatible con el Latino.Core en ejecución?
compat = inspector.compatible("latinodb")
si (compat["compatible"] == falso)
    escribir("Motivos:")
    escribir(compat["motivos"])
fin

# 4. Auditoría anti-suplantación: ¿qué resolvería incluir("latinodb")?
candidatos = inspector.localizar("latinodb")
desde (i = 0; i < lista.longitud(candidatos); i++)
    c = candidatos[i]
    escribir(c["ruta"])
    escribir(c["tipo"])          # "script" o "plugin"
    escribir(c["ganador"])       # cierto solo en el primero
    si (c["suplanta"] == cierto)
        escribir("¡Posible suplantación: el ganador oculta otro plugin!")
    fin
fin

# 5. Indicios heurísticos de capacidades (NO es un sandbox)
cap = inspector.capacidades("latinodb")
escribir(cap["archivos"]["detectado"])
escribir(cap["archivos"]["indicios"])
escribir(cap["esHeuristica"])    # cierto
escribir(cap["nota"])

# 6. Comparar dos versiones de un plugin
diff = inspector.comparar("anterior/miplugin.dll", "nueva/miplugin.dll")
escribir(diff["versionAnterior"])
escribir(diff["versionNueva"])
escribir(diff["agregadas"])
escribir(diff["eliminadas"])
escribir(diff["modificadas"])
escribir(diff["rompe"])          # cierto si hay funciones eliminadas

# 7. Documentación automática de la API (markdown por defecto, json o latdoc)
md = inspector.documentar("latinodb")
json = inspector.documentar("latinodb", "json")
latdoc = inspector.documentar("latinodb", "latdoc")
archivo.escribir("docs/latinodb.md", md)
archivo.escribir("docs/latinodb.json", json)
archivo.escribir("docs/latinodb.latdoc.json", latdoc)

# 7b. Módulos .lat con doc-comments ## (v1.1.0): inspección estática sin ejecutar
funcionesLat = inspector.funciones("utilidades.lat")        # funciones y métodos (métodos de diccionario/clase con modulo)
latdocLat = inspector.documentar("utilidades.lat", "latdoc") # esquema latdoc (esquema: 1, tipo: "lat")
mdLat = inspector.documentar("utilidades.lat", "markdown")   # referencia legible con parámetros y ejemplos

# 8. Entorno de ejecución y plugins ya cargados en este proceso
entorno = inspector.latino()
escribir(entorno["versionCore"])  # "1.0.81"
escribir(entorno["dotnet"])
escribir(entorno["so"])
cargados = inspector.cargados()
escribir(lista.longitud(cargados))
```

Notas de uso:

- El parámetro `ref` acepta un **nombre de plugin** (`"latinodb"`, se resuelve como `latinodb.dll` en CWD → directorio base → `base/lib`) o una **ruta directa** a un `.dll` (contiene `/` o `\`, o termina en `.dll`). En `inspector.funciones` e `inspector.documentar` también acepta un **módulo `.lat`**: si termina en `.lat` se analiza como script; si contiene `/` o `\` sin extensión se prueba `<ref>.lat` y luego `<ref>.dll`; si es un nombre sin ruta ni extensión se sigue el orden exacto de `incluir()` (CWD → directorio base → `base/lib`, `.lat` antes que `.dll`). El resto de funciones (`examinar`, `version`, `referencias`, `esPlugin`, `huella`, `compatible`, `capacidades`, `comparar`) siguen siendo exclusivas de binarios PE.')
- Todos los errores de uso, tipo, aridad o E/S lanzan `RuntimeError` con mensaje en español. Un archivo que no es PE válido lanza error, salvo dentro de `inspector.buscar()`, que lo reporta en la entrada correspondiente sin abortar el recorrido.
- `inspector.examinar`, `inspector.version`, `inspector.funciones`, `inspector.referencias`, `inspector.esPlugin`, `inspector.huella`, `inspector.compatible`, `inspector.capacidades` y `inspector.documentar` **no** cargan el ensamblado en el proceso: se pueden apuntar a binarios de cualquier origen con seguridad de ejecución. Del mismo modo, el análisis de un `.lat` es puramente léxico/estructural y **nunca ejecuta** el script.

## 4. Seguridad y Auditoría

### 4.1 Qué detecta `inspector.capacidades(ref)`

Analiza los metadatos (`TypeRef`, `MemberRef` y `ImplMap`/P/Invoke) y devuelve un diccionario con seis categorías, cada una con `{ detectado, indicios }`, más `esHeuristica: cierto` y `nota`:

| Categoría | Qué busca (ejemplos) |
|---|---|
| `red` | `System.Net.*`: `HttpClient`, `Sockets`, `WebClient`, `Dns`, etc. |
| `procesos` | `System.Diagnostics.Process`, `ProcessStartInfo`. |
| `archivos` | `System.IO.File`, `Directory`, `FileStream`, `StreamReader`/`StreamWriter`, `FileInfo`, `DirectoryInfo`, `FileSystemWatcher`. |
| `entorno` | `System.Environment`, `Microsoft.Win32.Registry*`. |
| `cargaDinamica` | `Assembly.Load*`, `AssemblyLoadContext*`, `System.Reflection.Emit.*`, `Activator.CreateInstance`, `Type.GetType`. |
| `nativo` | Filas `ImplMap` / métodos `PinvokeImpl` (incluye el nombre de la librería nativa desde `ModuleRef`), `NativeLibrary`, `Marshal`. |

> **Advertencia importante:** `inspector.capacidades()` es una **heurística estática** sobre metadatos; **no es un sandbox** ni una garantía de seguridad. Puede producir **falsos positivos** (un plugin legítimo que usa `File` o `HttpClient` aparecerá marcado) y **falsos negativos** (invocación por reflexión con cadenas construidas en tiempo de ejecución, código ofuscado, IL emitido dinámicamente o llamadas nativas indirectas pueden no dejar rastro en `TypeRef`/`MemberRef`). Un `detectado: cierto` indica **presencia de indicios**, no intención maliciosa; un `detectado: falso` **no** certifica que el plugin sea inocuo. Para ejecutar plugins no confiables use aislamiento del sistema operativo (contenedor, usuario sin privilegios, sin red), no este análisis.

### 4.2 Detectar un `.lat` o `.dll` local que suplanta un plugin instalado

`incluir(nombre)` resuelve en este orden: en cada carpeta base (`CWD` → directorio base de la aplicación → `base/lib`) prueba primero `<nombre>.lat` y luego `<nombre>.dll`. Eso significa que un archivo malicioso `latinodb.lat` o `latinodb.dll` colocado en el directorio actual **gana** sobre el `latinodb.dll` legítimo instalado en `lib/`.

`inspector.localizar("latinodb")` devuelve **todos** los candidatos en ese orden exacto, con `{ ruta, tipo, ganador, oculto, suplanta, tamano, sha256 }`:

- `ganador: cierto` solo en el primero (el que `incluir` cargaría).
- `oculto: cierto` en todos los candidatos posteriores.
- `suplanta: cierto` cuando el ganador está en el directorio actual o es un `.lat`, y además existe al menos un `.dll` oculto en otra ruta (por ejemplo `lib/`).

Patrón de auditoría recomendado en el arranque de una aplicación:

```latino
incluir("inspector")

candidatos = inspector.localizar("latinodb")
si (lista.longitud(candidatos) == 0)
    escribir("latinodb no está instalado")
sino
    si (candidatos[0]["suplanta"] == cierto)
        escribir("ALERTA: " .. candidatos[0]["ruta"] .. " suplanta al plugin instalado")
        escribir("SHA-256 del ganador: " .. candidatos[0]["sha256"])
    fin
fin
```

Complemente con `inspector.huella("latinodb")` (SHA-256 en hexadecimal minúsculo) para comparar contra una huella conocida y con `inspector.compatible(ref)` para detectar ensamblados que no referencian la versión esperada de `Latino.Core`.

### 4.3 Garantías de ejecución

- La inspección abre el archivo con `FileStream(..., FileMode.Open, FileAccess.Read, FileShare.Read)` y lo lee con `PEReader`/`MetadataReader`; **no** se llama a `Assembly.Load*` sobre el objetivo.
- `inspector.cargados()` solo recorre ensamblados **ya cargados** en el `AppDomain` actual y, si tienen `Location` en disco, relee sus metadatos estáticamente; no carga nada nuevo.

## 5. Referencia de las 14 funciones

Todas las funciones llevan `[LatinoExtension("inspector.<nombre>", ...)]` con ayuda en español. `ref` = nombre de plugin, ruta a `.dll` o (en `funciones` y `documentar`) nombre/ruta a un módulo `.lat`.

> **Versión de plugins sin `<Version>`:** si el plugin no declara `<Version>` en su `.csproj`, el SDK de .NET genera `AssemblyVersion 1.0.0.0` por defecto y `inspector` lo normaliza a **`1.0.0`**; por eso `version`, `versionEnsamblado` y `versionArchivo` pueden mostrar `1.0.0` / `1.0.0.0` aunque el proyecto no haya fijado versión. Si existe `<InformationalVersion>` (p. ej. `1.2.0+abc1234`), `version` devuelve la parte semántica sin el sufijo `+commit` (`1.2.0`) y `commit` expone `abc1234`.

### 5.1 Consulta (7)

| Función | Argumentos | Devuelve | Descripción |
|---|---|---|---|
| `inspector.examinar` | `ref` | `diccionario` | Ficha completa del binario: `{ nombre, ensamblado, version, versionCompleta, versionEnsamblado, versionArchivo, commit, framework, coreRequerido, ruta, tamano, sha256, administrado, esPlugin, compilacion, funciones }`. En archivos no administrados (nativos o sin metadatos CLI) `ensamblado`, `version`, `versionCompleta`, `versionEnsamblado`, `versionArchivo`, `commit`, `framework`, `coreRequerido` y `compilacion` son `nulo`, `administrado` y `esPlugin` son `falso` y `funciones` es `0`. |
| `inspector.version` | `ref` | `cadena` \| `nulo` | Versión semántica del plugin sin el sufijo `+commit`, o `nulo` si no está disponible (binario nativo/no administrado o sin versión). |
| `inspector.funciones` | `ref` | `lista` | En `.dll`: funciones que `incluir()` registraría, ordenadas ordinalmente por `nombre`: `{ nombre, modulo, argumentos, ayuda, retorno }`. `modulo` es `nulo` si la función es global; `argumentos`, `ayuda` y `retorno` son `nulo` si el atributo no declara ese campo. Lista vacía en binarios nativos o ensamblados sin funciones válidas. En `.lat`: funciones y métodos exportados en orden de aparición con el mismo contrato (`modulo` = contenedor; `argumentos` = parámetros formateados como `a, b = 2` o `nulo`; `ayuda` = descripción `##`; `retorno` = tipo de `@retorna`). |
| `inspector.referencias` | `ref` | `lista` | Ensamblados referenciados ordenados por `nombre`: `{ nombre, version, tipo }`, con `tipo` = `"bcl"` (catálogo embebido de 167 ensamblados), `"latino"` (`Latino.Core` o `Latino.*`) o `"tercero"`. Lista vacía en binarios nativos. |
| `inspector.esPlugin` | `ref` | `logico` | `cierto` si es un PE administrado que exporta al menos una función válida para `PluginLoader`; `falso` en nativos, ensamblados sin funciones o librerías como `TerceroLib`. |
| `inspector.huella` | `ref` | `cadena` | SHA-256 del archivo en hexadecimal minúsculo (64 caracteres). |
| `inspector.buscar` | `carpeta, [recursivo]` | `lista` | Recorre `carpeta` (no recursivo por defecto) en busca de `*.dll` ordenados ordinalmente por ruta y devuelve por cada uno `{ ruta, nombre, version, administrado, esPlugin, funciones, tamano, sha256, error }`. Un archivo dañado o no-PE **no** aborta: su entrada trae `error` con el mensaje, `administrado: falso`, `esPlugin: falso`, `funciones: 0`, `version: nulo` y `sha256: nulo`. En archivos válidos `error` es `nulo`. |

### 5.2 Entorno de ejecución (3)

| Función | Argumentos | Devuelve | Descripción |
|---|---|---|---|
| `inspector.cargados` | — | `lista` | Plugins cargados en el proceso actual (`AppDomain`), ordenados por `nombre` y `ruta`: `{ nombre, ensamblado, version, ruta, enInterprete, registradas, total }`. `enInterprete` es `cierto` si al menos una función está registrada en el intérprete (`Globals`); `registradas` cuenta las registradas y `total` las declaradas. |
| `inspector.localizar` | `nombre` | `lista` | Todos los candidatos `.lat`/`.dll` en el orden exacto de `incluir()`: `{ ruta, tipo, ganador, oculto, suplanta, tamano, sha256 }` (`tipo`: `"script"` o `"plugin"`). Si `nombre` trae extensión busca solo esa; si no, prueba `<nombre>.lat` y `<nombre>.dll` en CWD → directorio base → `base/lib`. Lista vacía si no hay candidatos. |
| `inspector.latino` | — | `diccionario` | Información del entorno Latino.NET en ejecución sin depender de `Assembly.Location`: `{ versionCore, versionCoreCompleta, dotnet, so, arquitectura, bits, baseDir }`. `versionCoreCompleta` es `nulo` si el ensamblado no expone `InformationalVersion`. |

### 5.3 Análisis y documentación (4)

| Función | Argumentos | Devuelve | Descripción |
|---|---|---|---|
| `inspector.compatible` | `ref` | `diccionario` | `{ compatible, coreRequerido, coreActual, motivos }`. `compatible` es `cierto` si el archivo es administrado, exporta funciones de plugin, referencia `Latino.Core` y la versión requerida es compatible con la actual (mismo major y (minor requerido < actual, o mismo minor con patch requerido ≤ actual)). `coreRequerido` es `nulo` si el ensamblado no referencia `Latino.Core`; `motivos` lista las razones cuando es incompatible. |
| `inspector.capacidades` | `ref` | `diccionario` | Análisis heurístico de metadatos: `{ red, procesos, archivos, entorno, cargaDinamica, nativo, esHeuristica, nota }`; cada categoría es `{ detectado, indicios }` con la lista de indicios encontrados. `esHeuristica` siempre es `cierto` y `nota` recuerda que no es un sandbox. |
| `inspector.comparar` | `refAnterior, refNueva` | `diccionario` | Compara dos versiones: `{ versionAnterior, versionNueva, agregadas, eliminadas, modificadas, rompe }`. `agregadas`/`eliminadas` son listas de funciones (`{ nombre, modulo, argumentos, ayuda, retorno }`); `modificadas` es lista de `{ nombre, camposModificados, antes, despues }` con `camposModificados` en `["argumentos", "retorno", "ayuda"]`; `rompe` es `cierto` si `eliminadas` no está vacía. `versionAnterior`/`versionNueva` pueden ser `nulo`. |
| `inspector.documentar` | `ref, [formato]` | `cadena` | Genera la referencia de API en `"markdown"` (por defecto), `"json"` o `"latdoc"` (UTF-8 sin BOM). Cualquier otro formato lanza `RuntimeError`. En `.dll`, `"json"` y `"markdown"` son idénticos a `v1.0.0`; `"latdoc"` emite `esquema: 1, tipo: "dll"`. En `.lat`, `"latdoc"` y `"json"` emiten `esquema: 1, tipo: "lat"` y `"markdown"` genera una referencia legible con resumen `@modulo`, tabla de símbolos, parámetros, retorno, `@obsoleto`, `@privado` y bloques `@ejemplo`. En binarios nativos devuelve un documento que indica que no es un ensamblado administrado; en ensamblados sin funciones indica que no exporta funciones de plugin. |

### 5.4 Soporte `.lat` (doc-comments `##`) y formato `latdoc` (esquema 1)

El análisis de `.lat` es un escáner léxico puro de una pasada (sin ejecutar el script y sin `Lexer.Tokenize()`, que descarta los comentarios): reconoce cadenas `"..."`/`'...'` con escapes, comentarios `/* */` (multilínea), `#` y `//`, y bloques de documentación `##`. Normaliza BOM inicial y a NFC, y acepta `\n` y `\r\n`.

**Reglas de los doc-comments `##`**

- Una línea que tras espacios/tabuladores empieza por `##` seguido de espacio, tabulador o fin de línea. `###` o más se ignora. Un `##` dentro de una cadena multilínea, dentro de `/* */` o al final de una línea de código **no** es doc-comment.
- Se quita `##` y **exactamente un** espacio o tabulador opcional. El bloque se asocia a la declaración de la línea inmediatamente siguiente; una línea en blanco lo desvincula (salvo el bloque `@modulo`).
- Etiquetas: `@param nombre [{tipo}] [texto]`, `@retorna`/`@retorno [{tipo}] [texto]`, `@tipo {tipo}`, `@ejemplo` (multilínea y múltiple), `@obsoleto [texto]` (`""` si está presente vacío, `null` si no aparece), `@privado`, `@modulo [texto]` (solo válido en el primer bloque, línea 1; si no hay línea en blanco después, el markdown muestra un aviso).
- Símbolos exportados en orden de aparición y **sin deduplicar** nombres repetidos: `funcion`/`fun` (`clase: "funcion"`), `funcion`/`fun` dentro de `clase` (`"metodo"`, `contenedor` = clase), `clase` (`"clase"`, firma con los parámetros del `constructor`), propiedades `mi.x`/`este.x`/`esta.x` (`"miembro"`), variables de primer nivel (`"variable"`; si el RHS es `fun(...)`/`funcion(...)` → `"funcion"`), y claves literales de diccionario (`"metodo"` si el valor es `fun(...)`/`funcion(...)`, si no `"miembro"`, con `contenedor` = variable del diccionario). Se excluyen variables locales a funciones/bloques, parámetros, variables de bucle, excepciones y palabras reservadas de `Lexer.Keywords`.
- Si un parámetro no declara `@param {tipo}`, el tipo se infiere del valor por defecto (número → `numero`, cadena → `texto`, booleano → `logico`, `nulo` → `nulo`). `porDefecto` conserva el texto literal exacto del código (`0.07`, `"€"`, `2024`).

**Esquema JSON `latdoc` (`esquema: 1`, UTF-8 sin BOM, `UnsafeRelaxedJsonEscaping`)**

```json
{
  "esquema": 1,
  "tipo": "lat",
  "nombre": "nombre_sin_extension",
  "resumen": null,
  "simbolos": [
    {
      "nombre": "calcularImpuesto",
      "clase": "funcion",
      "contenedor": null,
      "firma": "calcularImpuesto(monto, tasa = 0.07)",
      "descripcion": "Calcula el impuesto sobre un monto base.",
      "parametros": [
        { "nombre": "monto", "porDefecto": null, "tipo": "decimal", "descripcion": "Importe antes de impuestos" },
        { "nombre": "tasa", "porDefecto": "0.07", "tipo": "decimal", "descripcion": "Tasa porcentual a aplicar (0.07 = 7%)" }
      ],
      "retorno": { "tipo": "decimal", "descripcion": "Monto con impuesto incluido" },
      "ejemplos": ["impuesto = calcularImpuesto(100, 0.07)"],
      "obsoleto": "usar calcularIVA",
      "privado": true,
      "linea": 11
    }
  ]
}
```

Para un `.dll`, `inspector.documentar(ref, "latdoc")` emite el mismo esquema con `tipo: "dll"`, `resumen: null` y `simbolos[]` mapeados desde las funciones del plugin: `clase: "metodo"` si tiene módulo (si no `"funcion"`), `contenedor` = módulo, `firma` = `nombre(argumentos)`, `descripcion` = ayuda, `parametros` extraídos de `Args` (los corchetes marcan opcionales), `retorno: { tipo, descripcion: null }` o `null`, `ejemplos: []`, `obsoleto: null`, `privado: false` y `linea: null`.

El corpus de paridad vive en [`tests/doclat/`](tests/doclat) (5 pares `.lat`/`.json` copiados sin modificar de `latino-simbolos v0.2.0`) y se verifica con `JsonNode.DeepEquals` en `tests/Latino.Inspector.Tests/LatDocTests.cs`.

## 6. Compilación y pruebas

Requisitos:

- .NET SDK `10.0.100` (fijado en `global.json`, `rollForward: latestMinor`).
- `Latino.Core.dll` de **Latino.NET v1.0.81** en `runtime/lib/` (o `-p:LatinoCorePath=<ruta>`).
- Opcional para E2E: `probar.dll` v1.0.0 en `runtime/lib/` y el ejecutable `runtime/latino(.exe)`.

```bash
# Compilar y probar (xUnit, 98 pruebas)
dotnet build Latino.Inspector.slnx -c Release
dotnet test Latino.Inspector.slnx -c Release --no-build

# Pruebas E2E reales con probar.dll v1.0.0:
# copiar inspector.dll (SIN Latino.Core.dll) junto a pruebas/probar_inspector.lat
cp src/Latino.Inspector/bin/Release/net10.0/inspector.dll pruebas/
./runtime/latino.exe pruebas/probar_inspector.lat
# (en Windows: .\runtime\latino.exe pruebas\probar_inspector.lat)

# Empaquetado determinista (dist/stage, dist/final/inspector-v1.1.0.zip, SHA256SUMS.txt)
dotnet run build_inspector.cs
dotnet run build_inspector.cs -- --core-path /ruta/a/Latino.Core.dll
# o bien: LATINO_CORE_PATH=/ruta/a/Latino.Core.dll dotnet run build_inspector.cs
```

`build_inspector.cs` es una *file-based app* .NET 10 multiplataforma (usa `ProcessStartInfo.ArgumentList`, sin `cmd.exe`): limpia `dist/`, compila en Release, ejecuta las pruebas (fail-fast), verifica que la salida contiene **solo** `inspector.dll` (minúsculas exactas, sin `Latino.Core.dll`, sin otros `.dll` ni `*.deps.json`), prepara `dist/stage/` (`inspector.dll`, `LICENSE`, `README.md`), genera el ZIP determinista `dist/final/inspector-v1.1.0.zip` (orden ordinal, separador `/`, timestamp fijo `2026-01-01T00:00:00Z`, modo Unix `0644`) y `dist/final/SHA256SUMS.txt` (UTF-8 sin BOM, LF estricto, hash en minúsculas, dos espacios).

El workflow [`.github/workflows/ci.yml`](.github/workflows/ci.yml) compila y ejecuta las pruebas en **Windows, Linux y `macos-15-intel`**, el E2E con `probar.dll` en Windows y Linux, y el empaquetado determinista en Linux con verificación `sha256sum -c`.

## 7. Licencia

- **Latino.Plugin.Inspector (`inspector.dll`):** licencia **MIT**, `Copyright (c) 2026 Franklin A. Lara P.` — ver [`LICENSE`](LICENSE).
- **Cero dependencias de terceros:** el plugin no incluye ni referencia paquetes NuGet; solo usa el runtime .NET 10 y `Latino.Core` (MIT, aportado por el ejecutable `latino`). Por eso no se distribuye `THIRD-PARTY-NOTICES.txt`.
