# RFC: arriendos genéricos (v2)

- **Estado:** propuesta para discusión
- **Fecha:** 23 de diciembre de 2026
- **Alcance:** v2. No modifica `SPEC.md` v4.0 ni el código actual
- **Requisito previo:** cerrar los hallazgos A-01 a A-05 de `AUDIT_REPORT.md`

## 1. Resumen

El motor actual ya sirve para arrendar **espacios por hora**: salas, boxes, canchas, estudios. Falta poco para venderlo ahí, porque el cliente usa el lugar, se va y no se lleva nada.

Arrendar **cosas que salen del local** es otro producto. Exige garantía reembolsable, entrega y devolución, atrasos, daños e inventario. Forzarlo dentro de v1 rompería dos reglas centrales: que el pago nunca se devuelve por falta del cliente y que solo existen dos motivos de reembolso.

**Propuesta:**

1. Con v1, abrir uno o dos nichos de espacios por hora y validar ventas.
2. Construir v2 como módulos nuevos junto a `bookings` y `payments`, sin reescribirlos.
3. Empezar v2 por equipos audiovisuales. Es un nicho con reglas de garantía y atraso ya publicadas.

**Las estimaciones de reutilización, demanda y disposición a pagar son mías.** Se apoyan en precios públicos, no en entrevistas. Cada nicho necesita conversaciones con dueños antes de programar.

## 2. Qué sirve hoy

| Pieza | ¿Sirve para arrendar cualquier cosa? | Límite actual |
|---|---|---|
| `TSTZRANGE` semiabierto | Sí. Admite horas o semanas | Ninguno en el tipo |
| `EXCLUDE USING gist` | Sí, para una unidad identificada | Impide solapes solo en `exclusive` |
| `pooled` con cupos | Sí, para stock intercambiable | `max_capacity` hasta 500; no distingue unidades ni descuenta las dañadas |
| Recursos compuestos | Sí, para paquetes (cámara, lente y trípode) | Hasta 20 por requisito |
| Preparación y limpieza | Sí, para revisión entre arriendos | En minutos y con máximo de 24 h |
| `blackouts` | Sí, para mantenciones | Bloquea el recurso entero, no una cantidad |
| `availability_rules` | Parcial | `local_end > local_start`: no cruza medianoche. El bloque debe caber en un solo día |
| Duraciones | Parcial | Enteros en minutos, con máximo de 24 h |
| `Clp(i64)` | Sí | Ninguno |
| Un pago por reserva | Parcial | No cubre garantía ni cargos posteriores |
| `resource_type` y `category` | Parcial | Listas cerradas; cada rubro exige una migración corta |
| Adjuntos saneados | Sí, como base para fotos de entrega | Hoy los sube solo el cliente y vencen a los 30 días |
| Consentimientos con hash | Sí, como base para contratos | Solo tres tipos |
| Auditoría, privacidad, RBAC, outbox | Sí | Ninguno |

**Lectura por rubro:**

| Rubro | Ajuste con el modelo actual |
|---|---|
| Salas de ensayo y grabación, box por hora, canchas, turnos | Casi directo |
| Mobiliario | Stock resuelto; faltan entrega, daño y despacho |
| Herramientas y equipos audiovisuales | Agenda resuelta; faltan garantía, unidades y atrasos |
| Maquinaria y vehículos ligeros | Igual que el anterior, más seguros, documentos y mayor responsabilidad legal |

## 3. Qué falta y no debe forzarse en v1

### 3.1 Pago retenido y garantía son cosas distintas

| | Abono de v1 | Garantía de v2 |
|---|---|---|
| Naturaleza | Precio del servicio | Respaldo de una obligación |
| Si el cliente falta | Se retiene el 100% | Se libera: no hubo entrega ni daño |
| Si todo sale bien | Es ingreso del local | Se devuelve entera |
| Si hay daño o atraso | No aplica | Se retiene la parte justificada |
| Estado final | `forfeited` | `released`, `partially_captured`, `captured` |

Registrar la garantía en `payments` la volvería `forfeited` ante un `no_show`. Quedaría retenido un dinero que no corresponde al local.

**Medios de garantía:**

| Medio | Ventaja | Límite |
|---|---|---|
| Autorización con captura diferida | No se cobra si no hay daño; admite capturar menos | En Webpay, [una sola captura por autorización](https://www.transbankdevelopers.cl/documentacion/webpay-plus). Según su [página de producto](https://www.transbankdevelopers.cl/producto/webpay), máximo 7 días y solo crédito |
| Cobro y devolución | Sirve con débito y plazos largos | Cuesta comisión y demora la devolución |
| Documento o transferencia externa | Es la práctica común | El sistema solo registra la custodia |
| Sin garantía | Menor fricción | Solo para montos bajos o clientes frecuentes |

Con 7 días de tope, la autorización sirve para arriendos cortos. Para los largos se usa cobro y devolución. Los plazos de Webpay los leí en un resumen de la página, así que hay que confirmarlos con Transbank antes de diseñar.

### 3.2 Unidades de tiempo y atrasos

- **Unidades:** hora, media jornada, jornada, día, noche, semana. Una jornada no siempre dura lo mismo. [Film Haus](https://www.filmhaus.cl/contrato-arriendo-equipos-accesorios/) la define como 24 h más 4 h para retiro y entrega.
- **Días de calendario, no 24 horas:** con el cambio de hora, un día dura 23 o 25 horas. Calcular en la zona del local.
- **Cruce de medianoche:** el turno nocturno y los arriendos de varios días requieren separar *cuándo se puede retirar o devolver* de *cuánto tiempo queda ocupado*.
- **Tarifas por tramo:** precio por día decreciente y tarifa de fin de semana, con el detalle congelado en la reserva.
- **Atraso:** período de gracia, recargo por unidad y tope. Film Haus publica un 10% del valor de lista por hora y luego una jornada adicional con recargo.
- **Choque con el siguiente arriendo:** si un equipo no vuelve, no se debe mover ni cancelar nada automáticamente. El sistema alerta y propone otra unidad.

### 3.3 Inventario y estado

- **Activo serializado:** unidad con código propio, valor de reposición e historial.
- **Stock fungible:** cantidad sin identidad, como 200 sillas.
- **Estados de unidad:** `disponible`, `en_uso`, `mantencion`, `dañado`, `perdido`, `retirado`.
- **El estado no reemplaza la agenda.** `en_uso` describe el presente; la disponibilidad futura sale de las asignaciones. Una unidad dañada debe dejar de ofrecerse y mostrar las reservas afectadas.
- **Descuento por cantidad:** diez sillas rotas reducen el stock sin bloquear el resto.

### 3.4 Entrega y devolución

- Acta de salida y de retorno con lista de accesorios, fotos, medidores (horas, kilómetros, combustible), fecha y firma de ambas partes.
- Un acta firmada no se edita. Las correcciones se agregan como otra acta.
- El plazo de las fotos es distinto: deben durar hasta cerrar la garantía y vencer el plazo de reclamo.
- Modalidad por tramo: retiro en bodega o despacho, con dirección, ventana horaria y costo. La dirección es dato personal y se cifra.

### 3.5 Contratos y cumplimiento

| Tema | Qué exige |
|---|---|
| **Retracto** (Ley 19.496, [art. 3 bis b](https://www.sernac.cl/portal/609/w3-propertyvalue-58897.html)) | 10 días en contratos a distancia. En servicios se puede excluir, informándolo antes de forma inequívoca y destacada. Si no se envía confirmación escrita, sube a 90 días |
| **Cláusulas abusivas** ([art. 16](https://www.sernac.cl/portal/609/w3-propertyvalue-58716.html)) | No producen efecto las que eximen totalmente de responsabilidad al proveedor ni las que causan un desequilibrio importante. Los cobros por daño necesitan tabla previa, evidencia y derecho a objetar |
| **Datos personales** (Ley 21.719) | Rige desde el [15 de octubre de 2027](https://www.prieto.cl/en/congreso-despacha-la-postergacion-de-la-ley-n-21-719-nueva-ley-de-datos-personales-comenzara-a-regir-el-15-de-octubre-de-2027-2/). Guardar la verificación de identidad, no la foto de la cédula |
| **Vehículos** | SERNAC pide informar [kilometraje, combustible, cancelación y depósito](https://www.sernac.cl/604/w3-article-86298.html), y registra 760 reclamos entre 2020 y 2025. Falta revisar la responsabilidad del propietario por accidentes |
| **Impuestos** | Revisar con un contador el IVA del arriendo, los recargos y las retenciones por daño. Los competidores ya emiten documentos electrónicos |
| **Responsabilidad civil** | Contrato por rubro con uso permitido, custodia, robo, seguros y valor de reposición |

Todo texto debe validarlo un abogado. El sistema aporta versiones, hash, aceptación separada y copia al cliente.

## 4. Diseño propuesto

### 4.1 Perfil del rubro y política versionada

- **`vertical_profile`**: qué módulos están activos y qué vocabulario se usa. Lo define la plataforma.
- **`booking_policy`**: reglas comerciales del local, con versiones inmutables.

```sql
CREATE TABLE vertical_profiles (
    code TEXT PRIMARY KEY,              -- 'personal_care', 'space_hourly', 'equipment_rental'
    capabilities TEXT[] NOT NULL,       -- 'guarantee', 'handover', 'serialized_assets', 'delivery'
    is_active BOOLEAN NOT NULL
);

CREATE TABLE booking_policies (         -- [RLS], solo inserción
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    vertical_code TEXT NOT NULL REFERENCES vertical_profiles(code),
    version INT NOT NULL,
    time_unit TEXT NOT NULL CHECK (time_unit IN ('minute','hour','half_day','day','night')),
    grace_min INT NOT NULL DEFAULT 0 CHECK (grace_min >= 0),
    late_fee_mode TEXT NOT NULL CHECK (late_fee_mode IN ('none','fixed_clp','percentage')),
    late_fee_value BIGINT NOT NULL DEFAULT 0 CHECK (late_fee_value >= 0),
    late_fee_cap_clp BIGINT NULL,
    guarantee_mode TEXT NOT NULL CHECK (guarantee_mode IN ('none','authorization','charge','external')),
    guarantee_clp BIGINT NOT NULL DEFAULT 0 CHECK (guarantee_clp >= 0),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, vertical_code, version)
);
```

**Reglas:**

- `bookings` recibe una sola columna opcional: `policy_id`. Con `NULL` rige v1 sin cambios.
- La política no puede tocar las invariantes de v1. El abono sigue siendo no reembolsable y `forfeited` sigue siendo definitivo.
- Las reglas son columnas con tipo y `CHECK`, no JSON libre. Una regla monetaria mal escrita debe fallar al guardarse.
- En Rust, un enum exhaustivo de capacidades. Nada de `if vertical == "..."`.

### 4.2 Módulos nuevos

| Tabla | Función | Invariante principal |
|---|---|---|
| `guarantees` | Una por reserva: modo, monto y estado | Capturado más liberado nunca supera el monto |
| `guarantee_movements` | Autorización, captura, liberación | Solo inserción, con motivo y evidencia |
| `rental_charges` | Atraso, daño, limpieza, reposición | Exige acta o fotos y aviso al cliente |
| `assets` | Unidad serializada vinculada a un `resource` | Código único por local |
| `asset_status_events` | Historial de estado | Solo inserción |
| `stock_adjustments` | Unidades fuera de servicio por rango | No deja la capacidad bajo lo ya reservado |
| `handovers`, `handover_items` | Actas de salida y retorno | Inmutables una vez firmadas |
| `delivery_legs` | Despacho y retiro | Dirección cifrada |
| `contract_acceptances` | Contratos y anexos con hash | Solo inserción |

Todas llevan `tenant_id`, `FORCE RLS`, FK compuestas y auditoría, igual que v1.

**Unidades serializadas:** cada una es un `resource` `exclusive`, así reutiliza el `EXCLUDE`. El cliente elige un modelo y el sistema asigna la unidad.

### 4.3 Estados

`bookings.status` no cambia. La entrega tiene su propio ciclo:

```text
Entrega:   por_preparar → entregado → devuelto → en_revision → cerrado
                              └→ atrasado ─┘

Garantía:  pendiente → autorizada o cobrada → liberada
                                            → retenida_parcial
                                            → retenida_total
```

`atrasado` se calcula comparando la hora pactada con la ausencia de devolución. No se guarda como estado editable.

### 4.4 Dinero

- El abono y el saldo siguen en `payments`. La garantía y los cargos van en sus propias tablas.
- El saldo del arriendo exige más de un pago por reserva. Agregar `payment_kind` (`booking`, `balance`) y mantener `booking` como único en v1.
- Toda llamada al proveedor va fuera de la transacción, con intento guardado y conciliación. Por eso A-01 es requisito.
- Una garantía sin decisión se libera sola al vencer el plazo. El silencio favorece al cliente.
- Retener exige Step-Up, motivo, evidencia y un plazo para objetar.

### 4.5 Agenda

Separar tres conceptos que hoy están unidos:

1. **Ventana de operación:** cuándo se retira o devuelve.
2. **Período arrendado:** lo que se cobra.
3. **Rango bloqueado:** período más preparación y revisión.

El motor de bloques diarios se conserva para v1. Los arriendos por día usan una consulta distinta: *¿hay una unidad libre en todo este rango?*

### 4.6 Fases

| Fase | Contenido | Criterio de salida |
|---|---|---|
| 0 | Remediación Alta de la auditoría | Sin cobros perdidos ni duplicados |
| 1 | Nichos de espacios en v1: categorías, tipos de recurso y textos | 5 locales pagando |
| 2 | Perfiles, políticas y arriendo por día | v1 pasa todas sus pruebas sin cambios |
| 3 | Garantía y cargos | Capturado más liberado siempre cuadra |
| 4 | Unidades, actas, fotos y atrasos | Un arriendo completo sin planilla |
| 5 | Stock por cantidad, despacho y contratos | Primer local de mobiliario |
| 6 | Vehículos, solo tras revisión legal | Aprobación de abogado y seguro |

**Pruebas mínimas de v2:** dos personas arriendan la última unidad; cambio de hora dentro del arriendo; atraso que choca con otra reserva; captura parcial con reintento; `no_show` libera la garantía y retiene el abono; un acta firmada no se modifica; aislamiento entre locales en cada tabla nueva.

## 5. Nichos en Chile

**Cómo leer la tabla:**

- **Reutilización:** estimación propia de cuánto del motor sirve sin cambios.
- **Disposición a pagar:** hipótesis mensual sin IVA, por validar.
- Los nichos «v1» igual requieren ampliar `category` y, a veces, `resource_type`. Es una migración corta que no toca el núcleo.

**Referencias de precio de software:**

- AgendaPro Chile: $15.900 y $34.900 más IVA, según [un blog de un competidor](https://pabau.com/es/blog/agendapro-precios/). Su [página oficial](https://agendapro.com/cl/planes) no mostró cifras en mi búsqueda.
- [OpenCode](https://www.opencode.cl/servicios/arriendo), arriendo de maquinaria: desde 2 UF mensuales más IVA.
- [Booqable](https://www.capterra.com/p/138689/Booqable/pricing/), arriendo de equipos: US$29, US$69 y US$149.

### 5.1 Compatibles con v1

| Nicho | Dolor real | Competencia local | Pago mensual (hipótesis) | Reutil. | Riesgo legal y datos | Prioridad |
|---|---|---|---|---|---|---|
| **1. Salas de ensayo y estudios de grabación** | Horas vacías por bandas que no llegan. Una sala publica un [abono de 50%](https://www.matchmusic.cl/pages/sala-de-ensayo-matchmusic-en-santiago-centro) para asegurar el horario; otra [no pide anticipo](https://www.cazotte.cl/salas-de-ensayo/) | Reserva propia en [algunas salas](https://crearock.cl/); no hallé un software dominante | $20.000 a $40.000 | 90% | Bajo. Sin datos sensibles | **Alta: 1.º** |
| **2. Boxes de salud por hora** | Boxes ociosos y coordinación con muchos profesionales | [Clinix](https://www.clinix.cl/), [Boxly](https://www.boxly.cl/), [HugWork](https://hugwork.cl/); varios centros con reserva propia | $30.000 a $70.000 | 85% | Medio. Acreditar título. No guardar datos de pacientes | **Alta: 2.º** |
| **3. Estudios de fotografía y podcast** | Bloques de media jornada y montaje; ausencias caras | Sitios propios y mensajes; sin líder detectado | $20.000 a $45.000 | 90% | Bajo. Daños menores fuera del sistema | Alta |
| **4. Quinchos y salones** | Abonos por transferencia y confirmación manual | [Yadonde](https://portalinnova.cl/la-revolucionaria-plataforma-para-arrendar-espacios-por-hora/) y clasificados | $15.000 a $35.000 | 75% | Medio. Ruido, aforo y alcohol. No cruza medianoche; la garantía requiere v2 | Media |
| **5. Canchas de pádel y fútbol** | Ausencias y horas valle | **EasyCancha**, con [más de 750 clubes](https://www.descubre.vc/en/news/easycancha-the-app-that-transforms-sports-court-booking-2024-08-07) en 2024; [Playtomic](https://playtomic.com/es/precios) | $40.000 a $100.000 | 80% | Bajo. Cuidado con menores | Baja: líder instalado |
| **6. Salas de reuniones y cowork** | Ocupación y cobro por hora | [Lofwork](https://www.lofwork.cl/salas-de-reuniones-y-oficinas-privadas/), Regus y Spaces con sistema propio | $30.000 a $60.000 | 80% | Bajo. Clientes empresa piden factura | Media-baja |
| **7. Detailing y lavado con hora** | Bloques largos perdidos por ausencias | AgendaPro, [Washa](https://www.comparasoftware.com/washa) y mensajes | $15.000 a $35.000 | 85% | Medio. El vehículo queda en custodia | Media |

### 5.2 Habilitados solo con v2

| Nicho | Dolor real | Competencia local | Pago mensual (hipótesis) | Reutil. | Riesgo legal y datos | Prioridad |
|---|---|---|---|---|---|---|
| **8. Equipos audiovisuales** | Garantía en [cheque](https://www.filmhaus.cl/contrato-arriendo-equipos-accesorios/), fichas a mano, atrasos por hora y kits incompletos | Booqable; no hallé un líder local | $50.000 a $120.000 | 60% | Medio. Alto valor, robo e identidad | **Alta: 3.º y primero de v2** |
| **9. Herramientas menores** | Garantías, mantención y devoluciones tardías | [Sodimac](https://www.sodimac.cl/sodimac-cl/content/arriendo-de-herramientas-y-maquinaria-profesional) en arriendo; [Rentalit](https://www.rentalit.cl/software-arriendo-herramientas-chile) y OpenCode en software | $40.000 a $90.000 | 55% | Medio. Lesiones por mal uso | Media |
| **10. Mobiliario para eventos** | Conteo, roturas y rutas de despacho | [Sodimac](https://www.sodimac.cl/sodimac-cl/content/arriendo-de-equipos-para-eventos) y proveedores pequeños | $30.000 a $80.000 | 55% | Bajo-medio. Direcciones y reposición | Media |
| **11. Bicicletas y scooters** | Garantía, daños y robo | Plataformas móviles y tiendas turísticas; sin líder verificado | $30.000 a $70.000 | 55% | Alto. Accidentes y menores | Media-baja |
| **12. Maquinaria** | Contratos, horómetro, mantención y facturación | [RentalCore](https://rentalcore.cl/), [Softem](https://softem.cl/productos/gestion-de-arriendo-de-maquinaria/), [DoliOne](https://www.dolione.com/industries/arriendo-maquinaria/), Rentalit | 2 a 8 UF | 40% | Alto. Seguridad laboral y operadores | Baja: exige un ERP |
| **13. Vehículos ligeros** | Daños, combustible, multas y garantías | Cadenas internacionales y sistemas propios | $80.000 a $250.000 | 35% | **Muy alto.** Seguros, licencia y accidentes | Baja: solo fase 6 |

### 5.3 Los tres recomendados

1. **Salas de ensayo y estudios de grabación (v1).** Tienen tarifas públicas de $9.000 a $16.000 por hora, así que recuperar dos o tres horas al mes podría pagar el servicio. El abono obligatorio ataca su problema directo y no hay datos sensibles. Limitación: hoy no se puede cerrar después de medianoche.
2. **Boxes de salud por hora (v1).** Cada centro tiene varios boxes y arrendatarios recurrentes. Conviene venderle software al dueño, no competir como marketplace con Clinix y Boxly. Límite estricto: nunca registrar pacientes.
3. **Equipos audiovisuales (primero de v2).** Ya operan con contrato, garantía y recargos por atraso. Validan el módulo más difícil con inventarios acotados y sin los riesgos de vehículos o maquinaria.

## 6. Riesgos y decisiones

| Riesgo | Respuesta |
|---|---|
| Diluir el producto antes de vender v1 | No iniciar la fase 2 sin 5 locales de espacios pagando |
| Convertir la política en un lenguaje de reglas | Columnas con tipo; cada regla nueva exige un cliente real |
| Quedar como custodio de dinero ajeno | La garantía se cobra en la cuenta del local, nunca en la plataforma |
| Discusiones por daños | Actas firmadas, fotos, tabla previa y plazo para objetar |

**Validar antes de programar:**

1. Entrevistar a 10 dueños de salas de ensayo o estudios: ausencias al mes, forma de abono y precio aceptable.
2. Entrevistar a 5 centros de boxes: cómo cobran hoy y si usan Clinix o Boxly.
3. Pedir a 5 arrendadores audiovisuales su contrato y su historial de garantías retenidas.
4. Confirmar con Transbank y MercadoPago la captura diferida: plazo, tarjetas y comisión.
5. Revisar con un abogado la retención del abono, la exclusión del retracto y el cobro por daños.

**Decisiones abiertas:** si el cliente final pagará la garantía en línea o en el local; si un local puede operar dos rubros a la vez; y si la emisión de documentos tributarios será propia o integrada.
