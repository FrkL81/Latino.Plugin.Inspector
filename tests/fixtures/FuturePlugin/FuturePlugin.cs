using Latino.Core.Types;

namespace Latino.Fixtures.Future;

/// <summary>
/// Plugin compilado contra un stub de Latino.Core 9.0.0: sirve para probar que
/// inspector.compatible() detecta incompatibilidad de versión (coreRequerido &gt; coreActual).
/// </summary>
public static class FuturePlugin
{
    [LatinoExtension("futuro.hola",
        Args = "",
        Help = "Función de un plugin que requiere una versión futura de Latino.Core.",
        Returns = "logico")]
    public static LatinoObject Hola(List<LatinoObject> args) => new LatinoBoolean(true);
}
