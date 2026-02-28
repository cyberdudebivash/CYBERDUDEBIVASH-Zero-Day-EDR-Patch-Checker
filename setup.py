from setuptools import setup, find_packages

setup(
    name='cyberdudebivash-zero-day-edr',
    version='1.0.0',
    packages=find_packages(),
    install_requires=[
        'requests>=2.32.0',
        'pyyaml>=6.0.1',
        'numpy>=1.26.0',
    ],
    extras_require={
        'ai': ['torch>=2.4.0'],
    },
    entry_points={
        'console_scripts': [
            'cdb-zero-day-edr = cyberdudebivash_zero_day_edr.zero_day_checker:main',
        ],
    },
    author='Bivash Kumar (CyberDudeBivash)',
    description='Premium Zero-Day EDR & Patch Checker with QRadar + PyTorch AI',
    license='MIT',
)