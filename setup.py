from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="skullmap",
    version="2.0.3",
    author="Talha Imran",
    author_email="talhaimran20008@gmail.com",
    description="Multi-Cloud Attack Chain Intelligence Tool — See the full attack before the attacker does",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/Talha-Imran-cloud/skullmap",
    packages=find_packages(),
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
        "Topic :: System :: Systems Administration",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "Development Status :: 5 - Production/Stable",
    ],
    python_requires=">=3.10",
    install_requires=[
        "google-cloud-storage>=2.10.0",
        "google-cloud-resource-manager>=1.10.3",
        "google-cloud-iam>=2.12.1",
        "google-cloud-compute>=1.14.1",
        "google-cloud-functions>=1.13.0",
        "google-auth>=2.23.0",
        "boto3>=1.34.0",
        "botocore>=1.34.0",
        "azure-identity>=1.15.0",
        "azure-mgmt-storage>=21.0.0",
        "azure-mgmt-authorization>=3.0.0",
        "azure-mgmt-web>=7.0.0",
        "azure-mgmt-network>=25.0.0",
        "azure-mgmt-keyvault>=10.0.0",
        "oci>=2.112.0",
        "google-generativeai>=0.5.4",
        "rich>=13.7.0",
        "click>=8.1.7",
        "requests>=2.31.0",
        "python-dotenv>=1.0.0",
        "schedule>=1.2.1",
        "pyfiglet>=1.0.2",
        "flask>=3.0.0",
        "websockets>=12.0",
        "PyGithub>=2.1.1",
        "twilio>=8.10.0",
    ],
    entry_points={
        "console_scripts": [
            "skullmap=cli.main:cli",
        ],
    },
    include_package_data=True,
    keywords=[
        "security", "cloud", "pentesting",
        "gcp", "aws", "azure", "oracle",
        "attack-chain", "misconfiguration",
        "bug-bounty", "soc", "red-team"
    ],
    project_urls={
        "Website":    "https://cloudsentrix.netlify.app",
        "LinkedIn":   "https://www.linkedin.com/in/talha-imran-583a44420",
        "Bug Reports":"https://github.com/Talha-Imran-cloud/skullmap/issues",
        "Source":     "https://github.com/Talha-Imran-cloud/skullmap",
    },
)
