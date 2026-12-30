# WAILA
Weather Analysis and Intelligence for Logistic and Airports

[![Project](https://img.shields.io/badge/Project-WAILA-blueviolet)]()
[![Status](https://img.shields.io/badge/Status-In%20Development-orange)]()
[![Domain](https://img.shields.io/badge/Domain-Data%20Engineering-blue)]()

## Overview

WAILA (Weather Analysis and Intelligence for Logistics and Airports) is a data-oriented project focused on collecting, organizing, and analyzing meteorological information to support logistics and airport-related operations.

The project explores the integration of weather observations, geographic information, and structured databases to build a foundation for analyzing environmental conditions and their potential impact on transportation and airport operations.

## Project Objectives

- Collect and organize meteorological information from NOAA sources.
- Structure geographic and meteorological information within a relational database.
- Develop a data model connecting countries, locations, and weather stations.
- Establish a foundation for weather analysis and intelligence.
- Explore the relationship between meteorological conditions and logistics operations.

## Data Sources

The project uses meteorological information from the National Oceanic and Atmospheric Administration (NOAA).

- **NOAA:** National Oceanic and Atmospheric Administration.
- **Geographic information:** Countries, locations, and meteorological stations.
- **Weather observations:** Meteorological records associated with registered stations.

## Data Architecture

The database design focuses on organizing geographical entities and meteorological information into a structured data model.

Main data entities include:

- Countries
- Locations
- Weather Stations
- Meteorological Records

## Data Acquisition and Preparation

Python was used to download meteorological datasets from NOAA and prepare the information for database population.

The preparation process included:

- Downloading meteorological datasets from NOAA.
- Processing and organizing the downloaded files.
- Using the `split` utility to divide datasets into manageable sections.
- Preparing records for insertion into Oracle Database 21c.

## Database Design Constraints

The database population process followed specific academic requirements regarding the number of records per table:

- Minimum: More than 50 records per table.
- Maximum: 150 records per table.

These constraints guided the preparation and distribution of records across the database tables.
## Technologies

| Technology | Purpose |
|---|---|
| Oracle Database 21c | Relational database management and data storage |
| Python | NOAA data acquisition and file processing |
| SQL | Database definition, queries, and data management |
| NOAA | Meteorological data source |

## Project Structure

```text
WAILA/
├── data/
├── notebooks/
├── scripts/
├── database/
├── documentation/
└── README.md
```

*The directory structure will be updated to reflect the actual repository organization.*

## Project Status

WAILA is under development. Its current focus is on data collection, database organization, and establishing the foundations for meteorological data analysis.

## Author

**Manuel Cartín Hernández**

Data Science Engineering Student | Data Engineering & Data Platform Enthusiast

GitHub: [ManuelCartin](https://github.com/ManuelCartin)

---

*WAILA — Turning weather data into operational intelligence.*
