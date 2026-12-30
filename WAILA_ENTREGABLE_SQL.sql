/*
===============================================================================
PROYECTO: WAILA
ARCHIVO: WAILA_ENTREGABLE_SQL.sql
OBJETIVO:
  Reunir en un Ãºnico archivo documentado los scripts de seguridad,
  estructura, permisos y validaciÃ³n de WAILA.

IMPORTANTE:
  - Este archivo estÃ¡ organizado por conexiÃ³n/usuario. NO ejecutar todo
    indiscriminadamente en una sola conexiÃ³n.
  - Los bloques DDL crean objetos nuevos y estÃ¡n destinados a una instalaciÃ³n
    limpia del esquema WAILA_ADMIN. No volver a ejecutarlos sobre el esquema
    que ya tiene las tablas creadas, porque Oracle devolverÃ¡ errores de objetos
    existentes.
  - Los bloques de seguridad deben ejecutarse con una cuenta administrativa
    autorizada. Sustituir los marcadores de contraseÃ±a antes de usar CREATE USER.
  - La carga real de datos debe incorporarse en la secciÃ³n 6 cuando el archivo
    de carga definitivo estÃ© preparado. No se inventan datos en este entregable.
===============================================================================
*/


/* ============================================================================
   0. COMPROBAR CONEXION
   EJECUTAR COMO: ADMIN o el usuario que se quiera verificar
   OBJETIVO: Identificar usuario, base de datos y contenedor actual.
============================================================================ */

SELECT
    USER AS USUARIO_ACTUAL,
    SYS_CONTEXT('USERENV', 'DB_NAME') AS NOMBRE_BD,
    SYS_CONTEXT('USERENV', 'CON_NAME') AS CONTENEDOR
FROM DUAL;


/* ============================================================================
   1. SEGURIDAD: ROLES, PERFILES, FUNCIÃ“N Y USUARIOS
   EJECUTAR COMO: ADMIN
   OBJETIVO: Preparar los roles y perfiles para administraciÃ³n, carga y consulta.

   NOTA:
   - Si estos objetos ya existen, no volver a ejecutar CREATE ROLE/PROFILE/USER.
   - La funciÃ³n de verificaciÃ³n se crea en el esquema ADMIN.
   - Sustituir los marcadores de contraseÃ±a por contraseÃ±as seguras antes de
     ejecutar CREATE USER.
============================================================================ */

-- Comprobar privilegios administrativos disponibles.
SELECT PRIVILEGE
FROM SESSION_PRIVS
WHERE PRIVILEGE IN (
    'CREATE USER', 'ALTER USER', 'CREATE ROLE', 'CREATE PROFILE',
    'CREATE TABLESPACE', 'CREATE SESSION', 'CREATE TABLE', 'CREATE ANY TABLE'
)
ORDER BY PRIVILEGE;

-- Crear roles (solo si todavÃ­a no existen).
-- CREATE ROLE WAILA_ADMIN_R;
-- CREATE ROLE WAILA_CARGA_R;
-- CREATE ROLE WAILA_CONSULTA_R;

-- Crear perfiles (solo si todavÃ­a no existen).
-- CREATE PROFILE WAILA_ADMIN_PF LIMIT
--     SESSIONS_PER_USER 2
--     IDLE_TIME 30
--     FAILED_LOGIN_ATTEMPTS 5
--     PASSWORD_LOCK_TIME 1;
--
-- CREATE PROFILE WAILA_CARGA_PF LIMIT
--     SESSIONS_PER_USER 2
--     IDLE_TIME 20
--     FAILED_LOGIN_ATTEMPTS 5
--     PASSWORD_LOCK_TIME 1;
--
-- CREATE PROFILE WAILA_CONSULTA_PF LIMIT
--     SESSIONS_PER_USER 3
--     IDLE_TIME 30
--     FAILED_LOGIN_ATTEMPTS 5
--     PASSWORD_LOCK_TIME 1;

-- Funcion de validaciÃ³n de contraseÃ±as en el esquema ADMIN.
CREATE OR REPLACE FUNCTION VERIFICA_PASSWORD(
    p_username     VARCHAR2,
    p_password     VARCHAR2,
    p_old_password VARCHAR2
) RETURN BOOLEAN
IS
BEGIN
    IF p_old_password IS NOT NULL AND p_password = p_old_password THEN
        RAISE_APPLICATION_ERROR(-20001,
            'La nueva contraseÃ±a no puede ser igual a la anterior');
    END IF;

    IF LENGTH(p_password) < 16 THEN
        RAISE_APPLICATION_ERROR(-20002,
            'La contraseÃ±a debe tener al menos 16 caracteres');
    END IF;

    IF NOT REGEXP_LIKE(p_password, '[A-Z]') THEN
        RAISE_APPLICATION_ERROR(-20003,
            'Debe contener al menos una mayÃºscula');
    END IF;

    IF NOT REGEXP_LIKE(p_password, '[a-z]') THEN
        RAISE_APPLICATION_ERROR(-20004,
            'Debe contener al menos una minÃºscula');
    END IF;

    IF NOT REGEXP_LIKE(p_password, '[0-9]') THEN
        RAISE_APPLICATION_ERROR(-20005,
            'Debe contener al menos un nÃºmero');
    END IF;

    IF NOT REGEXP_LIKE(p_password, '[^A-Za-z0-9]') THEN
        RAISE_APPLICATION_ERROR(-20006,
            'Debe contener al menos un carÃ¡cter especial');
    END IF;

    IF REGEXP_LIKE(LOWER(p_password), 'oracle|password|admin|123456|abcd') THEN
        RAISE_APPLICATION_ERROR(-20007,
            'La contraseÃ±a contiene una secuencia no permitida');
    END IF;

    IF REGEXP_LIKE(p_password, '[[:space:]]') THEN
        RAISE_APPLICATION_ERROR(-20008,
            'La contraseÃ±a no debe contener espacios');
    END IF;

    IF REGEXP_LIKE(p_password, '(.)\1') THEN
        RAISE_APPLICATION_ERROR(-20009,
            'No se permiten caracteres consecutivos repetidos');
    END IF;

    RETURN TRUE;
END VERIFICA_PASSWORD;
/

-- Verificar que la funciÃ³n quedÃ³ vÃ¡lida.
SELECT OBJECT_NAME, STATUS
FROM USER_OBJECTS
WHERE OBJECT_NAME = 'VERIFICA_PASSWORD'
  AND OBJECT_TYPE = 'FUNCTION';

-- Asignar la funcionn a los perfiles (requiere que perfiles y funcion existan).
-- ALTER PROFILE WAILA_ADMIN_PF
--     LIMIT PASSWORD_VERIFY_FUNCTION ADMIN.VERIFICA_PASSWORD;
-- ALTER PROFILE WAILA_CARGA_PF
--     LIMIT PASSWORD_VERIFY_FUNCTION ADMIN.VERIFICA_PASSWORD;
-- ALTER PROFILE WAILA_CONSULTA_PF
--     LIMIT PASSWORD_VERIFY_FUNCTION ADMIN.VERIFICA_PASSWORD;

-- Crear usuarios solo si no existen. Sustituir los marcadores.
-- CREATE USER WAILA_ADMIN IDENTIFIED BY "<CONTRASENA_SEGURA_ADMIN>"
--     PROFILE WAILA_ADMIN_PF;
-- CREATE USER WAILA_CARGA IDENTIFIED BY "<CONTRASENA_SEGURA_CARGA>"
--     PROFILE WAILA_CARGA_PF;
-- CREATE USER WAILA_CONSULTA IDENTIFIED BY "<CONTRASENA_SEGURA_CONSULTA>"
--     PROFILE WAILA_CONSULTA_PF;

-- Asignacion de roles y sesion (ejecutar despuÃ©s de crear los usuarios).
-- GRANT WAILA_ADMIN_R TO WAILA_ADMIN;
-- GRANT WAILA_CARGA_R TO WAILA_CARGA;
-- GRANT WAILA_CONSULTA_R TO WAILA_CONSULTA;
-- GRANT CREATE SESSION TO WAILA_ADMIN;
-- GRANT CREATE SESSION TO WAILA_CARGA;
-- GRANT CREATE SESSION TO WAILA_CONSULTA;

-- Privilegios para que WAILA_ADMIN cree los objetos de su esquema.
-- GRANT CREATE TABLE, CREATE VIEW, CREATE SEQUENCE, CREATE PROCEDURE
--     TO WAILA_ADMIN;
-- ALTER USER WAILA_ADMIN QUOTA UNLIMITED ON DATA;


/* ============================================================================
   2. ESTRUCTURA DEL ESQUEMA
   EJECUTAR COMO: WAILA_ADMIN
   OBJETIVO: Crear las tablas, restricciones e Ã­ndices definitivos.

   NOTA:
   - Este bloque refleja el modelo acordado: no incluye los catÃ¡logos
     FIDE_UNIDAD_MEDIDA_TB ni FIDE_TIPO_MEDICION_TB.
   - FIDE_MEDICION_TB guarda directamente las variables meteorolÃ³gicas.
   - FIDE_AEROPUERTO_REF_TB se vincula con FIDE_ESTACION_METEO_TB mediante
     ID_ESTACION.
   - Ejecutar en un esquema limpio. En la base actual los objetos ya existen.
============================================================================ */

-- 2.1 Paises
CREATE TABLE FIDE_PAIS_TB (
    ID_PAIS NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY,
    NOMBRE_PAIS VARCHAR2(100) NOT NULL,
    CODIGO_ISO VARCHAR2(3) NOT NULL,
    CONSTRAINT PK_FIDE_PAIS PRIMARY KEY (ID_PAIS),
    CONSTRAINT UQ_FIDE_PAIS_ISO UNIQUE (CODIGO_ISO)
);

-- 2.2 Regiones
CREATE TABLE FIDE_REGION_TB (
    ID_REGION NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY,
    ID_PAIS NUMBER NOT NULL,
    NOMBRE_REGION VARCHAR2(100) NOT NULL,
    CONSTRAINT PK_FIDE_REGION PRIMARY KEY (ID_REGION),
    CONSTRAINT FK_REGION_PAIS FOREIGN KEY (ID_PAIS)
        REFERENCES FIDE_PAIS_TB (ID_PAIS),
    CONSTRAINT UQ_REGION_PAIS_NOMBRE UNIQUE (ID_PAIS, NOMBRE_REGION)
);

-- 2.3 Provincias / divisiones administrativas
CREATE TABLE FIDE_PROVINCIA_TB (
    ID_PROVINCIA NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY,
    ID_REGION NUMBER NOT NULL,
    NOMBRE_PROVINCIA VARCHAR2(100) NOT NULL,
    CONSTRAINT PK_FIDE_PROVINCIA PRIMARY KEY (ID_PROVINCIA),
    CONSTRAINT FK_PROVINCIA_REGION FOREIGN KEY (ID_REGION)
        REFERENCES FIDE_REGION_TB (ID_REGION),
    CONSTRAINT UQ_PROV_REGION_NOMBRE UNIQUE (ID_REGION, NOMBRE_PROVINCIA)
);

-- 2.4 Tipos de estacionn meteorologica
CREATE TABLE FIDE_TIPO_ESTACION_TB (
    ID_TIPO_ESTACION NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY,
    NOMBRE_TIPO VARCHAR2(60) NOT NULL,
    DESCRIPCION VARCHAR2(250),
    CONSTRAINT PK_FIDE_TIPO_EST PRIMARY KEY (ID_TIPO_ESTACION),
    CONSTRAINT UQ_FIDE_TIPO_EST UNIQUE (NOMBRE_TIPO)
);

-- 2.5 Estaciones meteorologicas
CREATE TABLE FIDE_ESTACION_METEO_TB (
    ID_ESTACION NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY,
    CODIGO_NOAA VARCHAR2(20) NOT NULL,
    NOMBRE_ESTACION VARCHAR2(200) NOT NULL,
    LATITUD NUMBER(9,6),
    LONGITUD NUMBER(9,6),
    ALTITUD NUMBER(8,2),
    ID_TIPO_ESTACION NUMBER NOT NULL,
    ID_PROVINCIA NUMBER NOT NULL,
    CONSTRAINT PK_FIDE_ESTACION PRIMARY KEY (ID_ESTACION),
    CONSTRAINT UQ_ESTACION_NOAA UNIQUE (CODIGO_NOAA),
    CONSTRAINT FK_EST_TIPO FOREIGN KEY (ID_TIPO_ESTACION)
        REFERENCES FIDE_TIPO_ESTACION_TB (ID_TIPO_ESTACION),
    CONSTRAINT FK_EST_PROVINCIA FOREIGN KEY (ID_PROVINCIA)
        REFERENCES FIDE_PROVINCIA_TB (ID_PROVINCIA),
    CONSTRAINT CK_EST_LATITUD CHECK (LATITUD IS NULL OR LATITUD BETWEEN -90 AND 90),
    CONSTRAINT CK_EST_LONGITUD CHECK (LONGITUD IS NULL OR LONGITUD BETWEEN -180 AND 180)
);

-- 2.6 Zonas geograficas
CREATE TABLE FIDE_ZONA_GEOGRAFICA_TB (
    ID_ZONA NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY,
    ID_PAIS NUMBER NOT NULL,
    ID_PROVINCIA NUMBER,
    NOMBRE_ZONA VARCHAR2(150) NOT NULL,
    TIPO_ZONA VARCHAR2(50),
    DESCRIPCION VARCHAR2(300),
    LATITUD_CENTRO NUMBER(9,6),
    LONGITUD_CENTRO NUMBER(9,6),
    GEOMETRIA CLOB,
    CONSTRAINT PK_FIDE_ZONA PRIMARY KEY (ID_ZONA),
    CONSTRAINT FK_ZONA_PAIS FOREIGN KEY (ID_PAIS)
        REFERENCES FIDE_PAIS_TB (ID_PAIS),
    CONSTRAINT FK_ZONA_PROVINCIA FOREIGN KEY (ID_PROVINCIA)
        REFERENCES FIDE_PROVINCIA_TB (ID_PROVINCIA),
    CONSTRAINT CK_ZONA_LAT CHECK (LATITUD_CENTRO IS NULL OR LATITUD_CENTRO BETWEEN -90 AND 90),
    CONSTRAINT CK_ZONA_LON CHECK (LONGITUD_CENTRO IS NULL OR LONGITUD_CENTRO BETWEEN -180 AND 180)
);

-- 2.7 Aeropuertos de referencia
CREATE TABLE FIDE_AEROPUERTO_REF_TB (
    ID_AEROPUERTO NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY,
    CODIGO_IATA VARCHAR2(3),
    CODIGO_ICAO VARCHAR2(4),
    NOMBRE_AEROPUERTO VARCHAR2(200) NOT NULL,
    ID_PROVINCIA NUMBER NOT NULL,
    ID_PAIS NUMBER NOT NULL,
    LATITUD NUMBER(9,6),
    LONGITUD NUMBER(9,6),
    ALTITUD NUMBER(8,2),
    ID_ESTACION NUMBER,
    CONSTRAINT PK_FIDE_AEROPUERTO PRIMARY KEY (ID_AEROPUERTO),
    CONSTRAINT UQ_AEROPUERTO_IATA UNIQUE (CODIGO_IATA),
    CONSTRAINT UQ_AEROPUERTO_ICAO UNIQUE (CODIGO_ICAO),
    CONSTRAINT FK_AERO_PROVINCIA FOREIGN KEY (ID_PROVINCIA)
        REFERENCES FIDE_PROVINCIA_TB (ID_PROVINCIA),
    CONSTRAINT FK_AERO_PAIS FOREIGN KEY (ID_PAIS)
        REFERENCES FIDE_PAIS_TB (ID_PAIS),
    CONSTRAINT FK_AERO_ESTACION FOREIGN KEY (ID_ESTACION)
        REFERENCES FIDE_ESTACION_METEO_TB (ID_ESTACION),
    CONSTRAINT CK_AERO_LAT CHECK (LATITUD IS NULL OR LATITUD BETWEEN -90 AND 90),
    CONSTRAINT CK_AERO_LON CHECK (LONGITUD IS NULL OR LONGITUD BETWEEN -180 AND 180)
);

-- 2.8 Mediciones meteorologicas
CREATE TABLE FIDE_MEDICION_TB (
    ID_MEDICION NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY,
    ID_ESTACION NUMBER NOT NULL,
    FECHA_HORA TIMESTAMP NOT NULL,
    WIND_DIRECTION_DEG NUMBER(5,2),
    WIND_SPEED_KT NUMBER(7,2),
    WIND_GUST_KT NUMBER(7,2),
    VISIBILITY_M NUMBER(10,2),
    ALTIMETER_HPA NUMBER(8,2),
    TEMPERATURE_C NUMBER(6,2),
    DEW_POINT_C NUMBER(6,2),
    CEILING_HEIGHT_FT NUMBER(10,2),
    SKY_COVER_LAYER_1 VARCHAR2(30),
    SKY_COVER_LAYER_BASE_1_FT NUMBER(10,2),
    PRES_KPA NUMBER(8,3),
    CODIGO_CALIDAD VARCHAR2(20),
    CODIGO_FUENTE VARCHAR2(30),
    CONSTRAINT PK_FIDE_MEDICION PRIMARY KEY (ID_MEDICION),
    CONSTRAINT FK_MED_ESTACION FOREIGN KEY (ID_ESTACION)
        REFERENCES FIDE_ESTACION_METEO_TB (ID_ESTACION),
    CONSTRAINT CK_MED_DIRECCION CHECK (WIND_DIRECTION_DEG IS NULL OR WIND_DIRECTION_DEG BETWEEN 0 AND 360),
    CONSTRAINT CK_MED_VIENTO CHECK (WIND_SPEED_KT IS NULL OR WIND_SPEED_KT >= 0),
    CONSTRAINT CK_MED_RAFAGA CHECK (WIND_GUST_KT IS NULL OR WIND_GUST_KT >= 0),
    CONSTRAINT CK_MED_VISIBILIDAD CHECK (VISIBILITY_M IS NULL OR VISIBILITY_M >= 0)
);

-- 2.9 Vuelos
CREATE TABLE FIDE_VUELO_TB (
    ID_VUELO NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY,
    CODIGO_VUELO VARCHAR2(20) NOT NULL,
    ID_AEROPUERTO_ORIG NUMBER NOT NULL,
    ID_AEROPUERTO_DEST NUMBER NOT NULL,
    FECHA_HORA_SALIDA TIMESTAMP NOT NULL,
    FECHA_HORA_ESTIMADA TIMESTAMP,
    TIPO_VUELO VARCHAR2(30),
    ESTADO_VUELO VARCHAR2(30) NOT NULL,
    CONSTRAINT PK_FIDE_VUELO PRIMARY KEY (ID_VUELO),
    CONSTRAINT FK_VUELO_AERO_ORIG FOREIGN KEY (ID_AEROPUERTO_ORIG)
        REFERENCES FIDE_AEROPUERTO_REF_TB (ID_AEROPUERTO),
    CONSTRAINT FK_VUELO_AERO_DEST FOREIGN KEY (ID_AEROPUERTO_DEST)
        REFERENCES FIDE_AEROPUERTO_REF_TB (ID_AEROPUERTO),
    CONSTRAINT CK_VUELO_AEROPUERTOS CHECK (ID_AEROPUERTO_ORIG <> ID_AEROPUERTO_DEST)
);

-- 2.10 Referencia del briefing para operaciones y analisis
CREATE TABLE FIDE_BRIEFING_TB (
    ID_BRIEFING NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY,
    ID_VUELO NUMBER NOT NULL,
    FECHA_HORA_GENERA TIMESTAMP NOT NULL,
    PERIODO_VALIDEZ_INI TIMESTAMP NOT NULL,
    PERIODO_VALIDEZ_FIN TIMESTAMP NOT NULL,
    RESUMEN_METEO VARCHAR2(1000),
    RIESGO_METEO VARCHAR2(30),
    ESTADO_BRIEFING VARCHAR2(30) NOT NULL,
    CONSTRAINT PK_FIDE_BRIEFING PRIMARY KEY (ID_BRIEFING),
    CONSTRAINT FK_BRIEFING_VUELO FOREIGN KEY (ID_VUELO)
        REFERENCES FIDE_VUELO_TB (ID_VUELO),
    CONSTRAINT CK_BRIEFING_PERIODO CHECK (PERIODO_VALIDEZ_FIN >= PERIODO_VALIDEZ_INI)
);
-- tabla intermedia
CREATE TABLE FIDE_ESTACION_STG_TB (
    ID_STG NUMBER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    LINEA_ORIGINAL VARCHAR2(1000) NOT NULL,
    FECHA_CARGA TIMESTAMP DEFAULT SYSTIMESTAMP
);
-- indices para claves foraneas y consultas frecuentes.
CREATE INDEX IX_REGION_PAIS ON FIDE_REGION_TB (ID_PAIS);
CREATE INDEX IX_PROV_REGION ON FIDE_PROVINCIA_TB (ID_REGION);
CREATE INDEX IX_EST_TIPO ON FIDE_ESTACION_METEO_TB (ID_TIPO_ESTACION);
CREATE INDEX IX_EST_PROVINCIA ON FIDE_ESTACION_METEO_TB (ID_PROVINCIA);
CREATE INDEX IX_ZONA_PAIS ON FIDE_ZONA_GEOGRAFICA_TB (ID_PAIS);
CREATE INDEX IX_ZONA_PROVINCIA ON FIDE_ZONA_GEOGRAFICA_TB (ID_PROVINCIA);
CREATE INDEX IX_AERO_PROVINCIA ON FIDE_AEROPUERTO_REF_TB (ID_PROVINCIA);
CREATE INDEX IX_AERO_PAIS ON FIDE_AEROPUERTO_REF_TB (ID_PAIS);
CREATE INDEX IX_AERO_ESTACION ON FIDE_AEROPUERTO_REF_TB (ID_ESTACION);
CREATE INDEX IX_MED_ESTACION_FECHA ON FIDE_MEDICION_TB (ID_ESTACION, FECHA_HORA);
CREATE INDEX IX_VUELO_AERO_ORIG ON FIDE_VUELO_TB (ID_AEROPUERTO_ORIG);
CREATE INDEX IX_VUELO_AERO_DEST ON FIDE_VUELO_TB (ID_AEROPUERTO_DEST);
CREATE INDEX IX_BRIEFING_VUELO ON FIDE_BRIEFING_TB (ID_VUELO);

-- alter FIDE_ESTACION_METEO_TB
-- Permitir que una estación no tenga provincia identificada.
ALTER TABLE FIDE_ESTACION_METEO_TB
MODIFY (ID_PROVINCIA NULL);

-- Añadir la relación directa con el país.
ALTER TABLE FIDE_ESTACION_METEO_TB
ADD (ID_PAIS NUMBER);

-- Crear la clave foránea al catálogo de países.
ALTER TABLE FIDE_ESTACION_METEO_TB
ADD CONSTRAINT FK_ESTACION_PAIS
FOREIGN KEY (ID_PAIS)
REFERENCES FIDE_PAIS_TB (ID_PAIS);
/* ============================================================================
   3. VISTAS METEOROLOGICAS
   EJECUTAR COMO: WAILA_ADMIN
   OBJETIVO:
     - FIDE_BRIEFING_ORIGEN_V: mediciones asociadas al aeropuerto de origen.
     - FIDE_BRIEFING_DESTINO_V: mediciones asociadas al aeropuerto de destino.
   Cada vista devuelve las mediciones de la estaciÃ³n asociada al aeropuerto
   dentro del perioodo de validez del briefing.
============================================================================ */

CREATE OR REPLACE VIEW FIDE_BRIEFING_ORIGEN_V AS
SELECT
    B.ID_BRIEFING,
    V.ID_VUELO,
    A.ID_AEROPUERTO,
    A.NOMBRE_AEROPUERTO,
    A.ID_ESTACION,
    M.ID_MEDICION,
    M.FECHA_HORA AS FECHA_HORA_MEDICION,
    M.WIND_DIRECTION_DEG,
    M.WIND_SPEED_KT,
    M.WIND_GUST_KT,
    M.VISIBILITY_M,
    M.ALTIMETER_HPA,
    M.TEMPERATURE_C,
    M.DEW_POINT_C,
    M.CEILING_HEIGHT_FT,
    M.SKY_COVER_LAYER_1,
    M.SKY_COVER_LAYER_BASE_1_FT,
    M.PRES_KPA,
    M.CODIGO_CALIDAD,
    M.CODIGO_FUENTE
FROM FIDE_BRIEFING_TB B
JOIN FIDE_VUELO_TB V ON V.ID_VUELO = B.ID_VUELO
JOIN FIDE_AEROPUERTO_REF_TB A ON A.ID_AEROPUERTO = V.ID_AEROPUERTO_ORIG
LEFT JOIN FIDE_MEDICION_TB M
    ON M.ID_ESTACION = A.ID_ESTACION
   AND M.FECHA_HORA BETWEEN B.PERIODO_VALIDEZ_INI AND B.PERIODO_VALIDEZ_FIN;

CREATE OR REPLACE VIEW FIDE_BRIEFING_DESTINO_V AS
SELECT
    B.ID_BRIEFING,
    V.ID_VUELO,
    A.ID_AEROPUERTO,
    A.NOMBRE_AEROPUERTO,
    A.ID_ESTACION,
    M.ID_MEDICION,
    M.FECHA_HORA AS FECHA_HORA_MEDICION,
    M.WIND_DIRECTION_DEG,
    M.WIND_SPEED_KT,
    M.WIND_GUST_KT,
    M.VISIBILITY_M,
    M.ALTIMETER_HPA,
    M.TEMPERATURE_C,
    M.DEW_POINT_C,
    M.CEILING_HEIGHT_FT,
    M.SKY_COVER_LAYER_1,
    M.SKY_COVER_LAYER_BASE_1_FT,
    M.PRES_KPA,
    M.CODIGO_CALIDAD,
    M.CODIGO_FUENTE
FROM FIDE_BRIEFING_TB B
JOIN FIDE_VUELO_TB V ON V.ID_VUELO = B.ID_VUELO
JOIN FIDE_AEROPUERTO_REF_TB A ON A.ID_AEROPUERTO = V.ID_AEROPUERTO_DEST
LEFT JOIN FIDE_MEDICION_TB M
    ON M.ID_ESTACION = A.ID_ESTACION
   AND M.FECHA_HORA BETWEEN B.PERIODO_VALIDEZ_INI AND B.PERIODO_VALIDEZ_FIN;


/* ============================================================================
   4. PERMISOS SOBRE LOS OBJETOS
   EJECUTAR COMO: WAILA_ADMIN
   OBJETIVO: Conceder acceso de carga y consulta mediante roles.
============================================================================ */

GRANT SELECT, INSERT, UPDATE ON FIDE_PAIS_TB TO WAILA_CARGA_R;
GRANT SELECT, INSERT, UPDATE ON FIDE_REGION_TB TO WAILA_CARGA_R;
GRANT SELECT, INSERT, UPDATE ON FIDE_PROVINCIA_TB TO WAILA_CARGA_R;
GRANT SELECT, INSERT, UPDATE ON FIDE_TIPO_ESTACION_TB TO WAILA_CARGA_R;
GRANT SELECT, INSERT, UPDATE ON FIDE_ESTACION_METEO_TB TO WAILA_CARGA_R;
GRANT SELECT, INSERT, UPDATE ON FIDE_ZONA_GEOGRAFICA_TB TO WAILA_CARGA_R;
GRANT SELECT, INSERT, UPDATE ON FIDE_AEROPUERTO_REF_TB TO WAILA_CARGA_R;
GRANT SELECT, INSERT, UPDATE ON FIDE_MEDICION_TB TO WAILA_CARGA_R;
GRANT SELECT, INSERT, UPDATE ON FIDE_VUELO_TB TO WAILA_CARGA_R;
GRANT SELECT, INSERT, UPDATE ON FIDE_BRIEFING_TB TO WAILA_CARGA_R;

GRANT SELECT ON FIDE_PAIS_TB TO WAILA_CONSULTA_R;
GRANT SELECT ON FIDE_REGION_TB TO WAILA_CONSULTA_R;
GRANT SELECT ON FIDE_PROVINCIA_TB TO WAILA_CONSULTA_R;
GRANT SELECT ON FIDE_TIPO_ESTACION_TB TO WAILA_CONSULTA_R;
GRANT SELECT ON FIDE_ESTACION_METEO_TB TO WAILA_CONSULTA_R;
GRANT SELECT ON FIDE_ZONA_GEOGRAFICA_TB TO WAILA_CONSULTA_R;
GRANT SELECT ON FIDE_AEROPUERTO_REF_TB TO WAILA_CONSULTA_R;
GRANT SELECT ON FIDE_MEDICION_TB TO WAILA_CONSULTA_R;
GRANT SELECT ON FIDE_VUELO_TB TO WAILA_CONSULTA_R;
GRANT SELECT ON FIDE_BRIEFING_TB TO WAILA_CONSULTA_R;
GRANT SELECT ON FIDE_BRIEFING_ORIGEN_V TO WAILA_CONSULTA_R;
GRANT SELECT ON FIDE_BRIEFING_DESTINO_V TO WAILA_CONSULTA_R;


/* ============================================================================
   5. VALIDACION FINAL
   EJECUTAR COMO: WAILA_ADMIN
   OBJETIVO: Verificar tablas, vistas, restricciones e Indices.
============================================================================ */

-- Tablas y vistas principales.
SELECT OBJECT_NAME, OBJECT_TYPE, STATUS
FROM USER_OBJECTS
WHERE OBJECT_NAME LIKE 'FIDE_%'
  AND OBJECT_TYPE IN ('TABLE', 'VIEW')
ORDER BY OBJECT_TYPE, OBJECT_NAME;

-- Restricciones deshabilitadas o no validadas.
SELECT TABLE_NAME, CONSTRAINT_NAME, CONSTRAINT_TYPE, STATUS, VALIDATED
FROM USER_CONSTRAINTS
WHERE TABLE_NAME LIKE 'FIDE_%'
  AND (STATUS <> 'ENABLED' OR VALIDATED <> 'VALIDATED')
ORDER BY TABLE_NAME, CONSTRAINT_NAME;

-- Errores de compilaciÃ³n de las vistas.
SELECT NAME, TYPE, LINE, POSITION, TEXT
FROM USER_ERRORS
WHERE NAME IN ('FIDE_BRIEFING_ORIGEN_V', 'FIDE_BRIEFING_DESTINO_V')
ORDER BY NAME, SEQUENCE;

-- Recuento de registros principales.
SELECT 'FIDE_PAIS_TB' AS TABLA, COUNT(*) AS REGISTROS FROM FIDE_PAIS_TB
UNION ALL
SELECT 'FIDE_ESTACION_METEO_TB', COUNT(*) FROM FIDE_ESTACION_METEO_TB
UNION ALL
SELECT 'FIDE_MEDICION_TB', COUNT(*) FROM FIDE_MEDICION_TB
UNION ALL
SELECT 'FIDE_AEROPUERTO_REF_TB', COUNT(*) FROM FIDE_AEROPUERTO_REF_TB
UNION ALL
SELECT 'FIDE_VUELO_TB', COUNT(*) FROM FIDE_VUELO_TB
UNION ALL
SELECT 'FIDE_BRIEFING_TB', COUNT(*) FROM FIDE_BRIEFING_TB;


/* ============================================================================
   6. CARGA DE DATOS
   EJECUTAR COMO: WAILA_CARGA
============================================================================ */
MERGE INTO FIDE_PAIS_TB P
USING (
    SELECT 'CR' CODIGO_ISO, 'Costa Rica' NOMBRE_PAIS FROM DUAL
    UNION ALL SELECT 'US', 'Estados Unidos' FROM DUAL
    UNION ALL SELECT 'GB', 'Reino Unido' FROM DUAL
    UNION ALL SELECT 'MX', 'México' FROM DUAL
    UNION ALL SELECT 'BR', 'Brasil' FROM DUAL
    UNION ALL SELECT 'CA', 'Canadá' FROM DUAL
    UNION ALL SELECT 'AR', 'Argentina' FROM DUAL
    UNION ALL SELECT 'CO', 'Colombia' FROM DUAL
    UNION ALL SELECT 'PE', 'Perú' FROM DUAL
    UNION ALL SELECT 'EC', 'Ecuador' FROM DUAL
    UNION ALL SELECT 'CL', 'Chile' FROM DUAL
    UNION ALL SELECT 'VE', 'Venezuela' FROM DUAL
    UNION ALL SELECT 'PA', 'Panamá' FROM DUAL
    UNION ALL SELECT 'GT', 'Guatemala' FROM DUAL
    UNION ALL SELECT 'HN', 'Honduras' FROM DUAL
    UNION ALL SELECT 'CU', 'Cuba' FROM DUAL
    UNION ALL SELECT 'DO', 'República Dominicana' FROM DUAL
    UNION ALL SELECT 'DE', 'Alemania' FROM DUAL
    UNION ALL SELECT 'FR', 'Francia' FROM DUAL
    UNION ALL SELECT 'SV', 'Salvador' FROM DUAL
    UNION ALL SELECT 'IT', 'Italia' FROM DUAL
    UNION ALL SELECT 'ES', 'España' FROM DUAL
    UNION ALL SELECT 'PT', 'Portugal' FROM DUAL
    UNION ALL SELECT 'BE', 'Bélgica' FROM DUAL
    UNION ALL SELECT 'DK', 'Dinamarca' FROM DUAL
    UNION ALL SELECT 'NO', 'Noruega' FROM DUAL
    UNION ALL SELECT 'JP', 'Japón' FROM DUAL
    UNION ALL SELECT 'ID', 'Indonesia' FROM DUAL
    UNION ALL SELECT 'IN', 'India' FROM DUAL
    UNION ALL SELECT 'HK', 'Hong Kong' FROM DUAL
    UNION ALL SELECT 'MO', 'Macao' FROM DUAL
    UNION ALL SELECT 'CN', 'China' FROM DUAL
    UNION ALL SELECT 'PG', 'Nueva Guinea' FROM DUAL
    UNION ALL SELECT 'AU', 'Australia' FROM DUAL
    UNION ALL SELECT 'SJ', 'Svalbard' FROM DUAL
    UNION ALL SELECT 'FI', 'Finlandia' FROM DUAL
    UNION ALL SELECT 'SE', 'Suecia' FROM DUAL
    UNION ALL SELECT 'TR', 'Turquía' FROM DUAL
    UNION ALL SELECT 'GR', 'Grecia' FROM DUAL
    UNION ALL SELECT 'ZA', 'Sudáfrica' FROM DUAL
    UNION ALL SELECT 'KR', 'Corea del Sur' FROM DUAL
    UNION ALL SELECT 'MN', 'Mongolia' FROM DUAL
    UNION ALL SELECT 'RU', 'Rusia' FROM DUAL
    UNION ALL SELECT 'AT', 'Austria' FROM DUAL
    UNION ALL SELECT 'CH', 'Suiza' FROM DUAL
    UNION ALL SELECT 'HU', 'Hungría' FROM DUAL
    UNION ALL SELECT 'BO', 'Bolivia' FROM DUAL
    UNION ALL SELECT 'PY', 'Paraguay' FROM DUAL
    UNION ALL SELECT 'UY', 'Uruguay' FROM DUAL
    UNION ALL SELECT 'BZ', 'Belice' FROM DUAL
) D
ON (P.CODIGO_ISO = D.CODIGO_ISO)
WHEN NOT MATCHED THEN
    INSERT (NOMBRE_PAIS, CODIGO_ISO)
    VALUES (D.NOMBRE_PAIS, D.CODIGO_ISO);

COMMIT;
-- region CR
-- 1. Insertar la región si aún no existe
INSERT INTO FIDE_REGION_TB (ID_PAIS, NOMBRE_REGION)
SELECT P.ID_PAIS, 'Región Chorotega'
FROM FIDE_PAIS_TB P
WHERE P.CODIGO_ISO = 'CR'
  AND NOT EXISTS (
      SELECT 1
      FROM FIDE_REGION_TB R
      WHERE R.ID_PAIS = P.ID_PAIS
        AND R.NOMBRE_REGION = 'Región Chorotega'
  );

-- 2. Insertar la provincia si aún no existe
INSERT INTO FIDE_PROVINCIA_TB (ID_REGION, NOMBRE_PROVINCIA)
SELECT R.ID_REGION, 'Guanacaste'
FROM FIDE_REGION_TB R
JOIN FIDE_PAIS_TB P ON P.ID_PAIS = R.ID_PAIS
WHERE P.CODIGO_ISO = 'CR'
  AND R.NOMBRE_REGION = 'Región Chorotega'
  AND NOT EXISTS (
      SELECT 1
      FROM FIDE_PROVINCIA_TB PR
      WHERE PR.ID_REGION = R.ID_REGION
        AND PR.NOMBRE_PROVINCIA = 'Guanacaste'
  );

COMMIT;

-- tipo estacion
INSERT INTO FIDE_TIPO_ESTACION_TB (
    NOMBRE_TIPO,
    DESCRIPCION
)
SELECT
    'Estación meteorológica de superficie',
    'Estación de superficie utilizada para recopilar observaciones meteorológicas.'
FROM DUAL
WHERE NOT EXISTS (
    SELECT 1
    FROM FIDE_TIPO_ESTACION_TB
    WHERE NOMBRE_TIPO = 'Estación meteorológica de superficie'
);

COMMIT;

-- inserty estacion
INSERT INTO FIDE_ESTACION_METEO_TB (
    CODIGO_NOAA,
    NOMBRE_ESTACION,
    LATITUD,
    LONGITUD,
    ALTITUD,
    ID_TIPO_ESTACION,
    ID_PROVINCIA,
    ID_PAIS
)
WITH PARSE_ESTACIONES AS (
    SELECT
        S.ID_STG,
        REGEXP_SUBSTR(
            S.LINEA_ORIGINAL,
            '^[A-Z0-9-]+'
        ) AS CODIGO_NOAA,

        TO_NUMBER(
            REGEXP_SUBSTR(
                S.LINEA_ORIGINAL,
                '^[A-Z0-9-]+[[:space:]]+(-?[0-9]+[.]?[0-9]*)',
                1, 1, NULL, 1
            ),
            '999999D999999',
            'NLS_NUMERIC_CHARACTERS=''.,'''
        ) AS LATITUD,

        TO_NUMBER(
            REGEXP_SUBSTR(
                S.LINEA_ORIGINAL,
                '^[A-Z0-9-]+[[:space:]]+-?[0-9]+[.]?[0-9]*[[:space:]]+(-?[0-9]+[.]?[0-9]*)',
                1, 1, NULL, 1
            ),
            '999999D999999',
            'NLS_NUMERIC_CHARACTERS=''.,'''
        ) AS LONGITUD,

        TO_NUMBER(
            REGEXP_SUBSTR(
                S.LINEA_ORIGINAL,
                '^[A-Z0-9-]+[[:space:]]+-?[0-9]+[.]?[0-9]*[[:space:]]+-?[0-9]+[.]?[0-9]*[[:space:]]+(-?[0-9]+[.]?[0-9]*)',
                1, 1, NULL, 1
            ),
            '999999D999999',
            'NLS_NUMERIC_CHARACTERS=''.,'''
        ) AS ALTITUD,

        REGEXP_SUBSTR(
            TRIM(S.LINEA_ORIGINAL),
            '[A-Z]{2}$'
        ) AS CODIGO_PAIS,

                TRIM(
            REGEXP_REPLACE(
                REGEXP_REPLACE(
                    REGEXP_REPLACE(
                        S.LINEA_ORIGINAL,
                        '^[A-Z0-9-]+[[:space:]]+-?[0-9]+[.]?[0-9]*[[:space:]]+-?[0-9]+[.]?[0-9]*[[:space:]]+-?[0-9]+[.]?[0-9]*[[:space:]]*',
                        ''
                    ),
                    '[[:space:]]+[A-Z]{2}$',
                    ''
                ),
                '^[A-Z]{2}[[:space:]]+',
                ''
            )
        ) AS NOMBRE_ESTACION

    FROM FIDE_ESTACION_STG_TB S
    WHERE S.ID_STG > 1
)
SELECT
    P.CODIGO_NOAA,
    P.NOMBRE_ESTACION,
    P.LATITUD,
    P.LONGITUD,
    CASE
        WHEN P.ALTITUD = -999.9 THEN NULL
        ELSE P.ALTITUD
    END,
    1,
    NULL,
    C.ID_PAIS
FROM PARSE_ESTACIONES P
JOIN FIDE_PAIS_TB C
    ON C.CODIGO_ISO = P.CODIGO_PAIS
WHERE NOT EXISTS (
    SELECT 1
    FROM FIDE_ESTACION_METEO_TB E
    WHERE E.CODIGO_NOAA = P.CODIGO_NOAA
);

COMMIT;

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación meteorológica automática',
        'Estación que registra y transmite observaciones mediante sensores automatizados.');

INSERT INTO FIDE_TIPO_ESTACION_TB
    (NOMBRE_TIPO, DESCRIPCION)
VALUES
    ('Boya meteorológica',
     'Recopila observaciones meteorológicas y oceánicas desde plataformas flotantes.');

INSERT INTO FIDE_TIPO_ESTACION_TB
    (NOMBRE_TIPO, DESCRIPCION)
VALUES
    ('Estación meteorológica de buque',
     'Registra observaciones atmosféricas desde embarcaciones.');

INSERT INTO FIDE_TIPO_ESTACION_TB
    (NOMBRE_TIPO, DESCRIPCION)
VALUES
    ('Estación meteorológica de plataforma marina',
     'Monitorea condiciones atmosféricas en plataformas marítimas.');

INSERT INTO FIDE_TIPO_ESTACION_TB
    (NOMBRE_TIPO, DESCRIPCION)
VALUES
    ('Estación de investigación atmosférica',
     'Realiza mediciones especializadas para investigaciones atmosféricas.');

INSERT INTO FIDE_TIPO_ESTACION_TB
    (NOMBRE_TIPO, DESCRIPCION)
VALUES
    ('Estación de monitoreo de aerosoles',
     'Registra concentraciones y características de partículas atmosféricas.');
     
INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación sinóptica',
'Realiza observaciones meteorológicas periódicas para análisis sinópticos.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación climatológica',
'Registra variables meteorológicas para estudios climáticos de largo plazo.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación pluviométrica',
'Registra la cantidad y distribución temporal de la precipitación.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación termométrica',
'Registra temperaturas ambientales mediante instrumentos especializados.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación higrométrica',
'Mide la humedad relativa del aire.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación anemométrica',
'Registra velocidad y dirección del viento.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación barométrica',
'Registra la presión atmosférica local.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación evaporimétrica',
'Mide la evaporación del agua en condiciones ambientales.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación actinométrica',
'Registra la radiación solar incidente.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación agrometeorológica',
'Recopila variables meteorológicas aplicadas a actividades agrícolas.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación aeronáutica METAR',
'Realiza observaciones meteorológicas rutinarias para operaciones aeronáuticas.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación aeronáutica SPECI',
'Registra observaciones meteorológicas especiales ante cambios significativos.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Sistema AWOS',
'Sistema automatizado de observación meteorológica para aeropuertos.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Sistema ASOS',
'Sistema automatizado de observación de superficie utilizado en aeropuertos.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de pista aeroportuaria',
'Monitorea condiciones meteorológicas relevantes para las pistas de aterrizaje.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de cabecera de pista',
'Registra condiciones meteorológicas en los extremos de las pistas aeroportuarias.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de visibilidad',
'Mide la visibilidad horizontal para aplicaciones meteorológicas y aeronáuticas.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de alcance visual RVR',
'Determina el alcance visual en pista mediante instrumentos especializados.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de detección de tormentas',
'Detecta condiciones asociadas con tormentas eléctricas.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de alerta meteorológica',
'Monitorea condiciones atmosféricas para emitir alertas preventivas.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de montaña',
'Registra variables meteorológicas en zonas de elevada altitud.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de valle',
'Monitorea condiciones atmosféricas en terrenos de valle.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación costera',
'Registra variables meteorológicas en zonas próximas al litoral.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación insular',
'Realiza observaciones meteorológicas en territorios insulares.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación polar',
'Monitorea condiciones atmosféricas en regiones polares.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación desértica',
'Registra variables meteorológicas en regiones áridas.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación tropical',
'Monitorea condiciones atmosféricas en regiones tropicales.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación urbana',
'Registra condiciones meteorológicas en entornos urbanos.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación rural',
'Recopila observaciones meteorológicas en entornos rurales.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación forestal',
'Monitorea variables atmosféricas en ecosistemas forestales.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación hidrometeorológica',
'Integra observaciones meteorológicas e hidrológicas.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de cuenca hidrográfica',
'Monitorea condiciones meteorológicas en cuencas hidrográficas.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación nivométrica',
'Registra la profundidad y características de la nieve.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación glaciológica',
'Monitorea variables ambientales en zonas glaciares.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de radiosonda',
'Obtiene perfiles verticales de temperatura, humedad y presión atmosférica.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de perfilador de viento',
'Determina perfiles verticales de velocidad y dirección del viento.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de radar meteorológico',
'Utiliza radar para detectar precipitación y fenómenos atmosféricos.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de recepción satelital',
'Recibe información meteorológica procedente de satélites.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de radiación ultravioleta',
'Mide los niveles de radiación ultravioleta ambiental.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de radiación global',
'Registra la radiación solar global incidente.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de radiación neta',
'Mide el balance de radiación entre la superficie y la atmósfera.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación de calidad del aire',
'Monitorea contaminantes atmosféricos y condiciones ambientales.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación marítima',
'Registra variables meteorológicas y ambientales sobre zonas marítimas.');

INSERT INTO FIDE_TIPO_ESTACION_TB (NOMBRE_TIPO, DESCRIPCION)
VALUES ('Estación oceanográfica',
'Monitorea variables atmosféricas y oceánicas en ambientes marinos.');


UPDATE FIDE_REGION_TB
SET NOMBRE_REGION = 'Región Brunca'
WHERE ID_REGION = 14;

INSERT INTO FIDE_REGION_TB
    (ID_PAIS, NOMBRE_REGION)
VALUES
    (24, 'Región Pacífico Central');
COMMIT;

INSERT INTO FIDE_REGION_TB (ID_PAIS, NOMBRE_REGION)
VALUES (57, 'OESTE');

INSERT INTO FIDE_REGION_TB (ID_PAIS, NOMBRE_REGION)
VALUES (47, 'OESTE');

INSERT INTO FIDE_REGION_TB (ID_PAIS, NOMBRE_REGION)
VALUES (25, 'CENTRAL');

INSERT INTO FIDE_REGION_TB (ID_PAIS, NOMBRE_REGION)
VALUES (49, 'CENTRAL');

-- UPDATE 
UPDATE FIDE_REGION_TB
SET NOMBRE_REGION = CASE ID_REGION
    WHEN 53 THEN 'NORESTE'
    WHEN 2  THEN 'NORESTE'
    WHEN 4  THEN 'SURESTE'
    WHEN 3  THEN 'SUR'
    WHEN 5  THEN 'CENTRAL'
    WHEN 8  THEN 'ESTE'
    WHEN 6  THEN 'OESTE'
    WHEN 7  THEN 'CENTRAL'
    WHEN 9  THEN 'SURESTE'
    WHEN 11 THEN 'CENTRAL'
    WHEN 12 THEN 'ESTE'
    WHEN 13 THEN 'OESTE'
    WHEN 33 THEN 'NORTE'
    WHEN 15 THEN 'CENTRAL'
    WHEN 17 THEN 'NORTE'
    WHEN 19 THEN 'NORTE'
    WHEN 20 THEN 'CENTRAL'
    WHEN 46 THEN 'ESTE'
    WHEN 21 THEN 'OESTE'
    WHEN 22 THEN 'NORTE'
    WHEN 24 THEN 'CENTRAL'
    WHEN 25 THEN 'CENTRAL'
    WHEN 27 THEN 'NORTE'
    WHEN 26 THEN 'SUR'
    WHEN 28 THEN 'NORTE'
    WHEN 30 THEN 'OESTE'
    WHEN 29 THEN 'CENTRAL'
    WHEN 31 THEN 'CENTRAL'
    WHEN 32 THEN 'CENTRAL'
    WHEN 35 THEN 'SUR'
    WHEN 36 THEN 'CENTRAL'
    WHEN 34 THEN 'CENTRAL'
    WHEN 37 THEN 'SUROESTE'
    WHEN 39 THEN 'CENTRAL'
    WHEN 38 THEN 'CENTRAL'
    WHEN 41 THEN 'CENTRAL'
    WHEN 40 THEN 'OESTE'
    WHEN 23 THEN 'SURESTE'
    WHEN 18 THEN 'CENTRAL'
    WHEN 42 THEN 'OESTE'
    WHEN 49 THEN 'OESTE'
    WHEN 43 THEN 'ESTE'
    WHEN 44 THEN 'CENTRAL'
    WHEN 45 THEN 'CENTRAL'
    WHEN 47 THEN 'SUR'
    WHEN 48 THEN 'NORTE'
END
WHERE ID_REGION IN (
    53, 2, 4, 3, 5, 8, 6, 7, 9, 11,
    12, 13, 33, 15, 17, 19, 20, 46, 21, 22,
    24, 25, 27, 26, 28, 30, 29, 31, 32, 35,
    36, 34, 37, 39, 38, 41, 40, 23, 18, 42,
    49, 43, 44, 45, 47, 48
);

UPDATE FIDE_REGION_TB
SET NOMBRE_REGION = 'NORESTE'
WHERE ID_REGION = 16
  AND ID_PAIS = 53;

UPDATE FIDE_REGION_TB
SET NOMBRE_REGION = 'NORTE'
WHERE ID_REGION = 10;

COMMIT;

-- provincia

UPDATE FIDE_PROVINCIA_TB
SET NOMBRE_PROVINCIA = CASE ID_PROVINCIA
    WHEN 16 THEN 'SCHONEFELD'
    WHEN 2  THEN 'BUENOS AIRES'
    WHEN 4  THEN 'MELBOURNE'
    WHEN 3  THEN 'KLAGENFURT'
    WHEN 5  THEN 'BRUSELAS'
    WHEN 8  THEN 'CIUDAD DE BELICE'
    WHEN 6  THEN 'EL ALTO'
    WHEN 7  THEN 'BRASILIA'
    WHEN 9  THEN 'TORONTO'
    WHEN 11 THEN 'SANTIAGO'
    WHEN 12 THEN 'SHANGAI'
    WHEN 13 THEN 'MEDELLIN'
    WHEN 33 THEN 'INCHEON'
    WHEN 1  THEN 'Guanacaste'
    WHEN 14 THEN 'PALMAR SUR'
    WHEN 15 THEN 'CAMAGUEY'
    WHEN 17 THEN 'NORRESUNDBY'
    WHEN 19 THEN 'QUITO'
    WHEN 20 THEN 'ARANJUEZ'
    WHEN 46 THEN 'FLORIDA'
    WHEN 21 THEN 'PORI'
    WHEN 22 THEN 'PARIS'
    WHEN 24 THEN 'ATENAS'
    WHEN 25 THEN 'CIUDAD DE GUATEMALA'
    WHEN 27 THEN 'SAN PEDRO SULA'
    WHEN 26 THEN 'New Territories'
    WHEN 28 THEN 'BUDAPEST'
    WHEN 30 THEN 'MANGALORE'
    WHEN 29 THEN 'YAKARTA'
    WHEN 31 THEN 'ROMA'
    WHEN 32 THEN 'OSAKA'
    WHEN 35 THEN 'TAIPA'
    WHEN 36 THEN 'CIUDAD DE MEXICO'
    WHEN 34 THEN 'SERGELEN'
    WHEN 37 THEN 'MOHLENPRIS'
    WHEN 39 THEN 'KOINAMBE'
    WHEN 38 THEN 'CIUDAD DE PANAMA'
    WHEN 41 THEN 'ASUNCION'
    WHEN 40 THEN 'CASCARES'
    WHEN 23 THEN 'LONDRES'
    WHEN 18 THEN 'SANTO DOMINGO'
    WHEN 42 THEN 'MOSKU'
    WHEN 49 THEN 'CAPE TOWN'
    WHEN 43 THEN 'ESTOCOLMO'
    WHEN 10 THEN 'ZURICH'
    WHEN 44 THEN 'GRUMANT'
    WHEN 45 THEN 'ESTAMBUL'
    WHEN 47 THEN 'MONTEVIDEO'
    WHEN 48 THEN 'VALENCIA'
END
WHERE ID_PROVINCIA BETWEEN 1 AND 49;

INSERT INTO FIDE_PROVINCIA_TB
    (ID_REGION, NOMBRE_PROVINCIA)
VALUES
    (93, 'LIMA');

INSERT INTO FIDE_PROVINCIA_TB
    (ID_REGION, NOMBRE_PROVINCIA)
VALUES
    (94, 'SAN MIGUEL');
    
COMMIT;

INSERT INTO FIDE_ZONA_GEOGRAFICA_TB (
    ID_PAIS,
    NOMBRE_ZONA
)
VALUES (
    53,
    'EUROPA OESTE'
);

commit;

-- vuelos
INSERT INTO FIDE_VUELO_TB (
    CODIGO_VUELO,
    ID_AEROPUERTO_ORIG,
    ID_AEROPUERTO_DEST,
    FECHA_HORA_SALIDA,
    FECHA_HORA_ESTIMADA,
    TIPO_VUELO,
    ESTADO_VUELO
)
WITH AEROPUERTOS AS (
    SELECT
        A.ID_AEROPUERTO,
        A.ID_PAIS,
        P.NOMBRE_PAIS
    FROM FIDE_AEROPUERTO_REF_TB A
    JOIN FIDE_PAIS_TB P
        ON A.ID_PAIS = P.ID_PAIS
),
NACIONALES AS (
    SELECT
        O.ID_AEROPUERTO AS ORIGEN,
        D.ID_AEROPUERTO AS DESTINO,
        ROW_NUMBER() OVER (
            ORDER BY O.ID_PAIS,
                     O.ID_AEROPUERTO,
                     D.ID_AEROPUERTO
        ) AS RN
    FROM AEROPUERTOS O
    JOIN AEROPUERTOS D
        ON O.ID_PAIS = D.ID_PAIS
       AND O.ID_AEROPUERTO < D.ID_AEROPUERTO
),
PAISES AS (
    SELECT
        ID_PAIS,
        MIN(ID_AEROPUERTO) AS ID_AEROPUERTO
    FROM AEROPUERTOS
    GROUP BY ID_PAIS
),
ORDEN_PAISES AS (
    SELECT
        ID_PAIS,
        ID_AEROPUERTO,
        ROW_NUMBER() OVER (ORDER BY ID_PAIS) AS RN,
        COUNT(*) OVER () AS TOTAL
    FROM PAISES
),
INTERNACIONALES AS (
    SELECT
        O.ID_AEROPUERTO AS ORIGEN,
        D.ID_AEROPUERTO AS DESTINO,
        ROW_NUMBER() OVER (ORDER BY O.RN) AS RN
    FROM ORDEN_PAISES O
    JOIN ORDEN_PAISES D
        ON D.RN = MOD(O.RN + 11, O.TOTAL) + 1
    WHERE O.RN <= 30
),
RUTAS AS (
    SELECT
        'NACIONAL' AS TIPO,
        ORIGEN,
        DESTINO
    FROM NACIONALES
    WHERE RN <= 20

    UNION ALL

    SELECT
        'INTERNACIONAL',
        ORIGEN,
        DESTINO
    FROM INTERNACIONALES
),
VUELOS AS (
    SELECT
        TIPO,
        ORIGEN,
        DESTINO,
        ROW_NUMBER() OVER (
            ORDER BY TIPO, ORIGEN, DESTINO
        ) AS NUMERO
    FROM RUTAS
)
SELECT
    CASE
        WHEN TIPO = 'NACIONAL'
        THEN 'WLA-NAC-' || LPAD(NUMERO, 3, '0')
        ELSE 'WLA-INT-' || LPAD(NUMERO - 20, 3, '0')
    END,
    ORIGEN,
    DESTINO,
    TIMESTAMP '2026-11-01 06:00:00'
        + NUMTODSINTERVAL((NUMERO - 1) * 6, 'HOUR'),
    TIMESTAMP '2026-11-01 06:00:00'
        + NUMTODSINTERVAL((NUMERO - 1) * 6 + 120, 'HOUR'),
    TIPO,
    'PROGRAMADO'
FROM VUELOS;

-- merge
MERGE INTO FIDE_AEROPUERTO_REF_TB A
USING (
    SELECT 1 ID_AEROPUERTO, 80 ID_ESTACION FROM DUAL
    UNION ALL SELECT 2, 79 FROM DUAL
    UNION ALL SELECT 3, 78 FROM DUAL
    UNION ALL SELECT 4, 30 FROM DUAL
    UNION ALL SELECT 5, 45 FROM DUAL
    UNION ALL SELECT 6, 13 FROM DUAL
    UNION ALL SELECT 7, 51 FROM DUAL
    UNION ALL SELECT 8, 48 FROM DUAL
    UNION ALL SELECT 9, 73 FROM DUAL
    UNION ALL SELECT 10, 75 FROM DUAL
    UNION ALL SELECT 11, 27 FROM DUAL
    UNION ALL SELECT 12, 26 FROM DUAL
    UNION ALL SELECT 13, 89 FROM DUAL
    UNION ALL SELECT 14, 81 FROM DUAL
    UNION ALL SELECT 15, 82 FROM DUAL
    UNION ALL SELECT 16, 83 FROM DUAL
    UNION ALL SELECT 17, 52 FROM DUAL
    UNION ALL SELECT 18, 57 FROM DUAL
    UNION ALL SELECT 19, 55 FROM DUAL
    UNION ALL SELECT 20, 53 FROM DUAL
    UNION ALL SELECT 21, 104 FROM DUAL
    UNION ALL SELECT 22, 102 FROM DUAL
    UNION ALL SELECT 23, 14 FROM DUAL
    UNION ALL SELECT 24, 107 FROM DUAL
    UNION ALL SELECT 25, 106 FROM DUAL
    UNION ALL SELECT 26, 105 FROM DUAL
    UNION ALL SELECT 27, 86 FROM DUAL
    UNION ALL SELECT 28, 32 FROM DUAL
    UNION ALL SELECT 29, 113 FROM DUAL
    UNION ALL SELECT 30, 111 FROM DUAL
    UNION ALL SELECT 31, 110 FROM DUAL
    UNION ALL SELECT 32, 108 FROM DUAL
    UNION ALL SELECT 33, 37 FROM DUAL
    UNION ALL SELECT 34, 38 FROM DUAL
    UNION ALL SELECT 35, 98 FROM DUAL
    UNION ALL SELECT 36, 96 FROM DUAL
    UNION ALL SELECT 37, 97 FROM DUAL
    UNION ALL SELECT 38, 24 FROM DUAL
    UNION ALL SELECT 39, 101 FROM DUAL
    UNION ALL SELECT 40, 99 FROM DUAL
    UNION ALL SELECT 41, 100 FROM DUAL
    UNION ALL SELECT 42, 47 FROM DUAL
    UNION ALL SELECT 43, 21 FROM DUAL
    UNION ALL SELECT 44, 20 FROM DUAL
    UNION ALL SELECT 45, 23 FROM DUAL
    UNION ALL SELECT 46, 22 FROM DUAL
    UNION ALL SELECT 47, 2 FROM DUAL
    UNION ALL SELECT 48, 3 FROM DUAL
    UNION ALL SELECT 49, 18 FROM DUAL
    UNION ALL SELECT 50, 19 FROM DUAL
    UNION ALL SELECT 51, 41 FROM DUAL
    UNION ALL SELECT 52, 42 FROM DUAL
    UNION ALL SELECT 53, 25 FROM DUAL
    UNION ALL SELECT 54, 43 FROM DUAL
    UNION ALL SELECT 55, 71 FROM DUAL
    UNION ALL SELECT 56, 16 FROM DUAL
    UNION ALL SELECT 57, 49 FROM DUAL
    UNION ALL SELECT 58, 94 FROM DUAL
    UNION ALL SELECT 59, 95 FROM DUAL
    UNION ALL SELECT 60, 10 FROM DUAL
    UNION ALL SELECT 61, 28 FROM DUAL
    UNION ALL SELECT 62, 29 FROM DUAL
    UNION ALL SELECT 63, 44 FROM DUAL
    UNION ALL SELECT 64, 39 FROM DUAL
    UNION ALL SELECT 65, 40 FROM DUAL
    UNION ALL SELECT 66, 5 FROM DUAL
    UNION ALL SELECT 67, 7 FROM DUAL
    UNION ALL SELECT 68, 31 FROM DUAL
    UNION ALL SELECT 69, 33 FROM DUAL
    UNION ALL SELECT 70, 34 FROM DUAL
    UNION ALL SELECT 71, 46 FROM DUAL
    UNION ALL SELECT 72, 36 FROM DUAL
    UNION ALL SELECT 73, 35 FROM DUAL
    UNION ALL SELECT 74, 67 FROM DUAL
    UNION ALL SELECT 75, 70 FROM DUAL
    UNION ALL SELECT 76, 65 FROM DUAL
    UNION ALL SELECT 77, 58 FROM DUAL
    UNION ALL SELECT 78, 60 FROM DUAL
    UNION ALL SELECT 79, 59 FROM DUAL
    UNION ALL SELECT 80, 61 FROM DUAL
    UNION ALL SELECT 81, 63 FROM DUAL
    UNION ALL SELECT 82, 64 FROM DUAL
    UNION ALL SELECT 83, 66 FROM DUAL
    UNION ALL SELECT 84, 50 FROM DUAL
    UNION ALL SELECT 85, 93 FROM DUAL
) C
ON (A.ID_AEROPUERTO = C.ID_AEROPUERTO)
WHEN MATCHED THEN
    UPDATE SET A.ID_ESTACION = C.ID_ESTACION;
    
-- briefing
INSERT INTO FIDE_BRIEFING_TB (
    ID_BRIEFING,
    ID_VUELO,
    FECHA_HORA_GENERA,
    PERIODO_VALIDEZ_INI,
    PERIODO_VALIDEZ_FIN,
    RESUMEN_METEO,
    RIESGO_METEO,
    ESTADO_BRIEFING
)
SELECT
    V.ID_VUELO,
    V.ID_VUELO,
    TIMESTAMP '2026-10-01 00:00:00',
    TIMESTAMP '2026-10-01 00:00:00',
    TIMESTAMP '2026-10-01 01:00:00',
    NULL,
    NULL,
    'GENERADO'
FROM FIDE_VUELO_TB V;
commit;
-- breifing
UPDATE FIDE_AEROPUERTO_REF_TB
SET NOMBRE_AEROPUERTO = 'aeródromo Nicoya'
WHERE ID_AEROPUERTO = 18;

UPDATE FIDE_AEROPUERTO_REF_TB
SET NOMBRE_AEROPUERTO = 'aeródromo palmar sur'
WHERE ID_AEROPUERTO = 19;
COMMIT;

UPDATE FIDE_BRIEFING_TB
SET RIESGO_METEO =
    CASE
        WHEN ID_BRIEFING IN (5, 10, 27, 43, 50)
            THEN 'ALTO'
        WHEN ID_BRIEFING IN (39, 41, 42)
            THEN 'MODERADO'
        WHEN ID_BRIEFING IN (24, 36, 40)
            THEN 'SIN_DATOS'
        ELSE 'BAJO'
    END
WHERE ID_BRIEFING BETWEEN 1 AND 50;

-- merge
MERGE INTO FIDE_BRIEFING_TB B
USING (
    WITH ORIGEN AS (
        SELECT
            ID_BRIEFING,
            MAX(NOMBRE_AEROPUERTO) AS AEROPUERTO,
            COUNT(ID_MEDICION) AS TOTAL_MEDICIONES,
            MAX(WIND_SPEED_KT) AS VIENTO_MAX,
            MAX(WIND_GUST_KT) AS RAFAGA_MAX,
            MIN(CASE WHEN VISIBILITY_M <= 20000 THEN VISIBILITY_M END) AS VISIBILIDAD_MIN,
            MIN(CASE WHEN CEILING_HEIGHT_FT <= 20000 THEN CEILING_HEIGHT_FT END) AS TECHO_MIN,
            ROUND(AVG(TEMPERATURE_C), 2) AS TEMPERATURA,
            ROUND(AVG(DEW_POINT_C), 2) AS ROCIO,
            ROUND(AVG(ALTIMETER_HPA), 2) AS PRESION,
            SUM(CASE WHEN VISIBILITY_M > 20000 THEN 1 ELSE 0 END) AS VISIBILIDAD_REVISION,
            SUM(CASE WHEN CEILING_HEIGHT_FT > 20000 THEN 1 ELSE 0 END) AS TECHO_REVISION
        FROM FIDE_BRIEFING_ORIGEN_V
        GROUP BY ID_BRIEFING
    ),
    DESTINO AS (
        SELECT
            ID_BRIEFING,
            MAX(NOMBRE_AEROPUERTO) AS AEROPUERTO,
            COUNT(ID_MEDICION) AS TOTAL_MEDICIONES,
            MAX(WIND_SPEED_KT) AS VIENTO_MAX,
            MAX(WIND_GUST_KT) AS RAFAGA_MAX,
            MIN(CASE WHEN VISIBILITY_M <= 20000 THEN VISIBILITY_M END) AS VISIBILIDAD_MIN,
            MIN(CASE WHEN CEILING_HEIGHT_FT <= 20000 THEN CEILING_HEIGHT_FT END) AS TECHO_MIN,
            ROUND(AVG(TEMPERATURE_C), 2) AS TEMPERATURA,
            ROUND(AVG(DEW_POINT_C), 2) AS ROCIO,
            ROUND(AVG(ALTIMETER_HPA), 2) AS PRESION,
            SUM(CASE WHEN VISIBILITY_M > 20000 THEN 1 ELSE 0 END) AS VISIBILIDAD_REVISION,
            SUM(CASE WHEN CEILING_HEIGHT_FT > 20000 THEN 1 ELSE 0 END) AS TECHO_REVISION
        FROM FIDE_BRIEFING_DESTINO_V
        GROUP BY ID_BRIEFING
    ),
    RESUMEN AS (
        SELECT
            B.ID_BRIEFING,
            CASE
                WHEN O.TOTAL_MEDICIONES = 0 THEN
                    O.AEROPUERTO || ': sin mediciones disponibles.'
                ELSE
                    O.AEROPUERTO || ': mediciones=' || O.TOTAL_MEDICIONES || '; ' ||
                    CASE WHEN O.VIENTO_MAX IS NOT NULL THEN
                        'viento máximo=' || TO_CHAR(O.VIENTO_MAX, 'FM999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' kt; ' END ||
                    CASE WHEN O.RAFAGA_MAX IS NOT NULL THEN
                        'ráfaga máxima=' || TO_CHAR(O.RAFAGA_MAX, 'FM999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' kt; ' END ||
                    CASE WHEN O.VISIBILIDAD_MIN IS NOT NULL THEN
                        'visibilidad mínima=' || TO_CHAR(O.VISIBILIDAD_MIN, 'FM9999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' m; ' END ||
                    CASE WHEN O.TECHO_MIN IS NOT NULL THEN
                        'techo mínimo=' || TO_CHAR(O.TECHO_MIN, 'FM9999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' ft; ' END ||
                    CASE WHEN O.TEMPERATURA IS NOT NULL THEN
                        'temperatura=' || TO_CHAR(O.TEMPERATURA, 'FM999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' °C; ' END ||
                    CASE WHEN O.ROCIO IS NOT NULL THEN
                        'punto de rocío=' || TO_CHAR(O.ROCIO, 'FM999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' °C; ' END ||
                    CASE WHEN O.PRESION IS NOT NULL THEN
                        'altímetro=' || TO_CHAR(O.PRESION, 'FM999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' hPa; ' END ||
                    CASE WHEN O.VISIBILIDAD_REVISION > 0 THEN
                        'advertencia: visibilidad sospechosa; ' END ||
                    CASE WHEN O.TECHO_REVISION > 0 THEN
                        'advertencia: techo sospechoso; ' END
            END AS RESUMEN_ORIGEN,
            CASE
                WHEN D.TOTAL_MEDICIONES = 0 THEN
                    D.AEROPUERTO || ': sin mediciones disponibles.'
                ELSE
                    D.AEROPUERTO || ': mediciones=' || D.TOTAL_MEDICIONES || '; ' ||
                    CASE WHEN D.VIENTO_MAX IS NOT NULL THEN
                        'viento máximo=' || TO_CHAR(D.VIENTO_MAX, 'FM999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' kt; ' END ||
                    CASE WHEN D.RAFAGA_MAX IS NOT NULL THEN
                        'ráfaga máxima=' || TO_CHAR(D.RAFAGA_MAX, 'FM999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' kt; ' END ||
                    CASE WHEN D.VISIBILIDAD_MIN IS NOT NULL THEN
                        'visibilidad mínima=' || TO_CHAR(D.VISIBILIDAD_MIN, 'FM9999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' m; ' END ||
                    CASE WHEN D.TECHO_MIN IS NOT NULL THEN
                        'techo mínimo=' || TO_CHAR(D.TECHO_MIN, 'FM9999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' ft; ' END ||
                    CASE WHEN D.TEMPERATURA IS NOT NULL THEN
                        'temperatura=' || TO_CHAR(D.TEMPERATURA, 'FM999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' °C; ' END ||
                    CASE WHEN D.ROCIO IS NOT NULL THEN
                        'punto de rocío=' || TO_CHAR(D.ROCIO, 'FM999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' °C; ' END ||
                    CASE WHEN D.PRESION IS NOT NULL THEN
                        'altímetro=' || TO_CHAR(D.PRESION, 'FM999990D00',
                        'NLS_NUMERIC_CHARACTERS=''.,''') || ' hPa; ' END ||
                    CASE WHEN D.VISIBILIDAD_REVISION > 0 THEN
                        'advertencia: visibilidad sospechosa; ' END ||
                    CASE WHEN D.TECHO_REVISION > 0 THEN
                        'advertencia: techo sospechoso; ' END
            END AS RESUMEN_DESTINO
        FROM FIDE_BRIEFING_TB B
        LEFT JOIN ORIGEN O ON O.ID_BRIEFING = B.ID_BRIEFING
        LEFT JOIN DESTINO D ON D.ID_BRIEFING = B.ID_BRIEFING
    )
    SELECT
        ID_BRIEFING,
        RESUMEN_ORIGEN || ' ' || RESUMEN_DESTINO AS RESUMEN_METEO
    FROM RESUMEN
) R
ON (B.ID_BRIEFING = R.ID_BRIEFING)
WHEN MATCHED THEN
    UPDATE SET B.RESUMEN_METEO = R.RESUMEN_METEO;
    
COMMIT;

/* ============================================================================
   7. PRUEBA DE CONEXION DE CARGA
   EJECUTAR COMO: WAILA_CARGA
============================================================================ */

SELECT
    USER AS USUARIO_ACTUAL,
    SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA') AS ESQUEMA_ACTUAL
FROM DUAL;

SELECT COUNT(*) AS TOTAL_PAISES
FROM WAILA_ADMIN.FIDE_PAIS_TB;


/* ============================================================================
   8. PRUEBA DE CONEXION DE CONSULTA
   EJECUTAR COMO: WAILA_CONSULTA
============================================================================ */

SELECT
    USER AS USUARIO_ACTUAL,
    SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA') AS ESQUEMA_ACTUAL
FROM DUAL;

SELECT COUNT(*) AS TOTAL_PAISES
FROM WAILA_ADMIN.FIDE_PAIS_TB;

-- Ejemplo de consulta de los briefings meteorolÃ³gicos.
SELECT *
FROM WAILA_ADMIN.FIDE_BRIEFING_ORIGEN_V;

SELECT *
FROM WAILA_ADMIN.FIDE_BRIEFING_DESTINO_V;


/* ============================================================================
   FIN DEL ARCHIVO
============================================================================ */
